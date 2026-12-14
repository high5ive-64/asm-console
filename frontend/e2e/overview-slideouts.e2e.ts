import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

// #192: asset class, ATT&CK and CVE confidence open a slide-out, in every layout the Overview shows them in.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover" })));
  await page.goto(`/scans/${LATEST}`);
});

const drawer = (page: import("@playwright/test").Page) => page.getByRole("dialog", { name: "Detail" });

test("a row of Exposure by asset class lists its hosts, and a host opens the host drawer", async ({ page }) => {
  await page.getByRole("button", { name: /^Own hosts/ }).click();
  await expect(drawer(page).getByText(/^Own hosts · \d+$/)).toBeVisible();
  const host = drawer(page).locator(".reflink").first();
  await expect(host).toBeVisible();
  await host.click();
  await expect(drawer(page).getByText("Back")).toBeVisible();   // pushed onto the stack, not a new page
  await page.keyboard.press("Escape");
  await expect(drawer(page)).toHaveCount(0);
});

test("the ATT&CK radar shows numbers on hover and opens a tactic, then a technique, then its findings", async ({ page }) => {
  const dot = page.locator(".radar-hit").first();
  await dot.scrollIntoViewIfNeeded();
  await dot.hover();
  await expect(page.locator(".radar-tip")).toContainText(/\d+/);
  await dot.click();
  await expect(drawer(page).locator(".dtype", { hasText: "ATT&CK tactic" })).toBeVisible();
  await drawer(page).locator(".chip.mitre").first().click();
  await expect(drawer(page).locator(".dtype", { hasText: /^ATT&CK technique/ })).toBeVisible();
  await expect(drawer(page).getByRole("link", { name: "MITRE page" })).toBeVisible();
  await drawer(page).locator(".reflink").first().click();   // a finding: the existing detail
  await expect(drawer(page).getByText("Back")).toBeVisible();
});

test("a technique chip in the tactic list opens the slide-out, not the Findings tab", async ({ page }) => {
  await page.locator(".mitre-techs .chip-btn").first().click();
  await expect(drawer(page).locator(".dtype", { hasText: /^ATT&CK technique/ })).toBeVisible();
  await expect(page).not.toHaveURL(/tab=findings/);
});

test("a CVE confidence cell lists the CVEs and hosts behind it", async ({ page }) => {
  await page.locator(".vmx-btn").first().click();
  await expect(drawer(page).locator(".dtype", { hasText: "CVE confidence" })).toBeVisible();
  await expect(drawer(page).getByRole("heading", { name: /^CVEs, worst first/ })).toBeVisible();
  await expect(drawer(page).getByRole("heading", { name: /^Hosts behind them/ })).toBeVisible();
  await drawer(page).getByRole("button", { name: "Open all in Findings →" }).click();
  await expect(page).toHaveURL(/tab=findings/);
});

// #193: the posture card says why it is rated this way
test("the Security posture card opens the rules behind the rating, what would change it, and how far to trust it", async ({ page }) => {
  await page.locator(".kpibig", { hasText: "Security posture" }).click();
  const d = drawer(page);
  await expect(d.locator(".dtype", { hasText: "Security posture" })).toBeVisible();
  await expect(d.getByRole("heading", { name: /^Red rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(d.getByRole("heading", { name: /^Amber rules · \d+ of \d+ fired$/ })).toBeVisible();
  await expect(d.getByRole("heading", { name: "What would change it" })).toBeVisible();
  await expect(d.getByText(/sources ran/)).toBeVisible();
  await expect(d.locator(".rule-clear").first()).toContainText("clear");   // the rules that did not fire are listed too
  await d.locator("button.reflink").first().click();                         // a fired rule opens its findings
  await expect(page.getByRole("tab", { name: /^Findings/ })).toHaveAttribute("aria-selected", "true");
});

// #195: a high-severity host in the technology and port drawers gets a red dot, not the green of the AI-confidence dots
test("the technology drawer never colours a host green for severity", async ({ page }) => {
  await page.locator("details.secondary-detail summary", { hasText: "Technologies" }).click();
  await page.locator("button.techbar-btn").first().click();
  await expect(drawer(page).locator(".sev-dot").first()).toBeVisible();
  await expect(drawer(page).locator(".sg-dot.sg-high")).toHaveCount(0);
});

test("the port drawer never colours a host green for severity", async ({ page }) => {
  await page.locator("button.mcard-c", { hasText: /open ports/i }).first().click();   // the exposed services drawer
  await drawer(page).locator("button.exposed-row").first().click();                  // then one port
  await expect(drawer(page).locator(".sev-dot").first()).toBeVisible();
  await expect(drawer(page).locator(".sg-dot.sg-high")).toHaveCount(0);
});
