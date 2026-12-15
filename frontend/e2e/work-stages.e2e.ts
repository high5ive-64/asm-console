import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #194: the Work tab in two stages. Stage 1 says how many hosts are identified (status, owner, criticality); stage 2 is a
// remediation brief per host, pre-filled from the scan. Read-only here: a criticality can't be unset, so nothing is written.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
});

test("Work says how many hosts are identified, and what a row still needs", async ({ page }) => {
  const progress = page.getByRole("group", { name: "Identification progress" });
  await expect(progress).toContainText(/\d+ of \d+ hosts identified/);
  await expect(progress.getByRole("progressbar")).toHaveAttribute("aria-valuenow", /\d+/);
  await expect(page.locator(".brief-link").first()).toContainText(/Brief/);
});

test("Identify opens criticality, owner and team on any host", async ({ page }) => {
  const row = page.locator("tbody tr", { has: page.locator(".brief-link") }).first();
  await row.getByRole("button", { name: "Identify ▸" }).click();
  const fields = page.locator(".identify-fields").first();
  await expect(fields.getByLabel(/^Criticality for /)).toBeVisible();
  await expect(fields.getByText("Owner")).toBeVisible();
  await row.getByRole("button", { name: "Hide identify" }).click();
  await expect(page.locator(".identify-fields")).toHaveCount(0);
});

test("a brief opens with why it ranks there, the issues, the fix and what shares its servers", async ({ page }) => {
  await page.locator(".brief-link").filter({ hasText: /./ }).first().getByRole("button", { name: /^Brief/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".dtype", { hasText: "Remediation brief" })).toBeVisible();
  await expect(d.locator(".brief-score")).toContainText(/\d+\/100/);
  await expect(d.getByRole("heading", { name: /^Issues · \d+/ })).toBeVisible();
  for (const n of [1, 2, 3]) await expect(d.getByRole("region", { name: new RegExp(`^Step ${n}`) })).toBeVisible();   // #205: identify, owner, escalate
  const issue = d.locator("button.reflink").first();
  if (await issue.count()) {                       // an issue opens its finding on top of the brief, and Back returns
    await issue.click();
    await expect(d.getByText("Back")).toBeVisible();
  }
});

// #205: the order of work (identify, find owner, escalate, wait), a priority and SLA clock per host, and the escalation card.
test("the stage strip counts hosts per step and filters the list", async ({ page }) => {
  const strip = page.getByRole("group", { name: "Order of work" });
  const all = await strip.getByRole("button", { name: /^Any step/ }).locator(".chip-n").innerText();
  let total = 0;
  for (const label of ["Identify", "Find owner", "Escalate", "Waiting on owner", "Closed"]) {
    total += Number(await strip.getByRole("button", { name: new RegExp(`${label} \\d+$`) }).locator(".chip-n").innerText());
  }
  expect(total).toBe(Number(all));                                       // every host is at exactly one step
  const identify = strip.getByRole("button", { name: /Identify \d+$/ });
  const n = Number(await identify.locator(".chip-n").innerText());
  await identify.click();
  await expect(identify).toHaveClass(/on/);
  await expect(page.locator("tbody tr", { has: page.locator(".brief-link") })).toHaveCount(n);
  await expect(page.locator(".step-pill").first()).toContainText("Identify");
  await identify.click();                                                // clicking again shows every step
  await expect(strip.getByRole("button", { name: /^Any step/ })).toHaveClass(/on/);
});

test("the list is most urgent first, with a priority and the time left on its SLA", async ({ page }) => {
  await expect(page.locator("td.pri-cell .tag").first()).toBeVisible();   // the list has loaded
  const pris = await page.locator("td.pri-cell .tag").allInnerTexts();
  expect(pris.length).toBeGreaterThan(1);
  const rank = pris.map((p) => Number(p.slice(1)));
  expect(rank).toEqual([...rank].sort((a, b) => a - b));               // P1 before P2 before P3 before P4
  await expect(page.locator("td.sla-cell").first()).toContainText(/(\d+ d left of \d+|overdue \d+ d|no clock yet)/);
});

test("the brief is three steps ending in what the owner must do, and copies as a message", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.locator(".brief-link").filter({ hasText: /./ }).first().getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  await expect(d.locator(".brief-pri")).toHaveText(/^P[1-4]$/);
  const s1 = d.getByRole("region", { name: /^Step 1: Is it ours/ });
  const s2 = d.getByRole("region", { name: /^Step 2: Who owns it/ });
  const s3 = d.getByRole("region", { name: /^Step 3/ });
  await expect(s1).toBeVisible(); await expect(s2).toBeVisible(); await expect(s3).toBeVisible();
  for (const k of ["Risk", "Exploitability", "Criticality", "Exposure"]) await expect(s3.locator(".wk-kv .lab", { hasText: k })).toBeVisible();
  const actions = s3.locator(".wk-actions li");
  expect(await actions.count()).toBeGreaterThanOrEqual(2);
  await expect(actions.last()).toContainText(/^Reply/);                  // always ends with the reply-by line
  await s3.getByRole("button", { name: "Copy as message" }).click();
  await expect(s3.getByRole("button", { name: "Copied" })).toBeVisible();
  const text = await page.evaluate(() => navigator.clipboard.readText());
  expect(text).toMatch(/priority/); expect(text).toContain("What we need from you:"); expect(text).toMatch(/\n1\. /);
});

// #208: the card can start (or manage) the ticket itself. Nothing is created here, the panel is only opened and closed.
test("the escalation card opens the ticket panel on top, and Escape closes the panel but not the brief", async ({ page }) => {
  await page.locator(".brief-link").filter({ hasText: /./ }).first().getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const d = page.getByRole("dialog", { name: "Detail" });
  const s3 = d.getByRole("region", { name: /^Step 3/ });
  await s3.getByRole("button", { name: /^(Create ticket|Manage ticket)/ }).click();
  const panel = page.getByRole("dialog", { name: /^(New ticket|Ticket) · / });
  await expect(panel).toBeVisible();
  await page.keyboard.press("j");                                         // the brief underneath must not move to the next host
  await expect(panel).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(d.getByRole("region", { name: /^Step 3/ })).toBeVisible();   // the brief is still open
});

// #210: the restyle. Each row reads Priority, Host and why, Next step, SLA; the next step is a pill with a real button.
test("a row shows why it ranks, its next step as a pill with a button, and an SLA bar", async ({ page }) => {
  await expect(page.getByRole("group", { name: "Order of work" })).toContainText("Work");
  const row = page.locator("tbody tr", { has: page.locator(".step-pill") }).first();
  await expect(row.locator(".host-why")).not.toBeEmpty();                  // the reasons under the host, not only a tooltip
  await expect(row.locator(".step-pill")).toContainText(/Identify|Find owner|Escalate|Waiting on owner|Closed/);
  await expect(row.locator(".next-step").getByRole("button", { name: /^(Brief|Escalate)/ })).toBeVisible();   // a button, not a phrase in a sentence
  await expect(row.locator("td.sla-cell")).toContainText(/(\d+ d left of \d+|overdue \d+ d|no clock yet)/);
  if (await row.locator(".sla-bar").count()) await expect(row.locator(".sla-bar")).toHaveAttribute("aria-label", /\d+% of the \d+-day SLA used/);
});

test("the card marks what is ready and lists the owner's actions as a checklist", async ({ page }) => {
  await page.locator(".brief-link").filter({ hasText: /./ }).first().getByRole("button", { name: /^(Brief|Escalate)/ }).click();
  const s3 = page.getByRole("dialog", { name: "Detail" }).getByRole("region", { name: /^Step 3/ });
  await expect(s3.locator(".wk-check li").first()).toBeVisible();
  await expect(s3.getByRole("button", { name: /^(\+ Create ticket|Manage ticket)/ })).toBeVisible();
});
