import { expect, test } from "@playwright/test";
import { LATEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// #31: the seeded acme.com scan has a closed ticket on api.acme.com (its two nginx findings resolved by it)
// and an open one on agent.acme.com. The seed applies those states through the real auto-resolve path; the
// server has no ticketing credentials, so a live poll answers "unknown" and the UI shows the last state seen.

test("findings resolved by a closed ticket leave the open list and show under Resolved", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  const nginx = page.locator("button.fgroup-toggle", { hasText: /nginx/i });
  await expect(page.locator("button.fgroup-toggle").first()).toBeVisible();
  await expect(nginx).toHaveCount(0);

  await page.getByLabel("Status", { exact: true }).selectOption("resolved");
  await expect(nginx.first()).toBeVisible();
  await expect(page.locator("button.fgroup-toggle", { hasText: /pan-os/i })).toHaveCount(0);
  await nginx.first().click();
  const row = page.locator(".fgroup.open tbody tr").first();
  await expect(row.getByRole("combobox", { name: /Status for/ })).toHaveValue("resolved");
  await expect(row.getByText("by ticket")).toBeVisible();
  await page.getByLabel("Status", { exact: true }).selectOption("resolved-hand");
  await expect(page.locator("button.fgroup-toggle")).toHaveCount(0);
  await page.getByLabel("Status", { exact: true }).selectOption("open-ticket");      // hosts with a ticket that isn't closed
  const withTicket = await page.locator("button.fgroup-toggle").count();
  await page.getByLabel("Status", { exact: true }).selectOption("open");
  expect(withTicket).toBeGreaterThan(0);
  await expect.poll(() => page.locator("button.fgroup-toggle").count()).toBeGreaterThan(withTicket);
  await page.getByLabel("Status", { exact: true }).selectOption("resolved");
  await expect(nginx.first()).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/resolved-findings.png" });
});

test("Changes and the host drawer say how findings were resolved (#402)", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=changes`);
  const card = page.locator("section.card", { has: page.getByRole("heading", { name: "Resolved with a ticket (2)" }) });
  await expect(card.getByText(/nginx 1\.18\.0/).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: /^Resolved (by hand|with no ticket)/ })).toHaveCount(0);
  await page.goto(`/scans/${LATEST}?tab=findings&status=resolved-ticket`);
  await page.locator("button.fgroup-toggle", { hasText: /nginx/i }).first().click();
  await page.getByRole("button", { name: /Details, references/ }).first().click();
  await expect(page.getByText("resolved by ticket")).toBeVisible();
  await page.getByTitle("Open host").first().click();
  const drawer = page.getByRole("dialog", { name: "Detail" });
  await expect(drawer.getByRole("heading", { name: "Resolved on this host (4)" })).toBeVisible();      // its own two, and two shared with other hosts
  await expect(drawer.getByText("by ticket", { exact: true })).toHaveCount(4);
});

test("a resolved finding doesn't label its issue's still-open host as resolved (#402)", async ({ page }) => {
  await page.route(/\/api\/scans\/[^/]+\/findings\/\d+$/, async (route) => {      // what the server sends when another finding of the issue is open
    const res = await route.fetch();
    return route.fulfill({ response: res, json: { ...(await res.json()), hosts: ["open.acme.com"], hosts_resolved: [], hosts_resolved_by: {} } });
  });
  await page.goto(`/scans/${LATEST}?tab=findings&status=resolved-ticket`);
  await page.locator("button.fgroup-toggle", { hasText: /nginx/i }).first().click();
  await page.getByRole("button", { name: /Details, references/ }).first().click();
  await expect(page.getByRole("button", { name: "open.acme.com" }).first()).toBeVisible();
  await expect(page.getByText(/^resolved by/)).toHaveCount(0);
});

test("a linked ticket shows its last known state when the provider can't be asked", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=triage`);
  const row = page.locator("tr", { has: page.getByText("agent.acme.com", { exact: true }) }).first();
  await expect(row.getByRole("link", { name: "ACME-497" })).toBeVisible();
  await expect(row.locator(".wf-ticket-val")).toContainText("open");
  await row.screenshot({ path: "e2e/screenshots/triage-ticket.png" });
  // the closed ticket must be listed too (it went missing when the seed put api.acme.com in the CMDB)
  const closed = page.locator("tr", { has: page.getByText("api.acme.com", { exact: true }) }).first();
  await expect(closed.getByRole("link", { name: "ACME-502" })).toBeVisible();
  await expect(closed.locator(".wf-ticket-val")).toContainText("closed");
});

test("Triage filters hosts by ticket status, and shows a ticket whatever the host's decision", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=triage`);
  const hostRow = (h: string) => page.locator("tr", { has: page.getByText(h, { exact: true }) });

  // #94: legacy.acme.com is "shouldn't exist", not investigating; its ticket used to be hidden
  await expect(hostRow("legacy.acme.com").getByText("ACME-471")).toBeVisible();
  // #94: CMDB hosts are listed, marked, with their ticket; being known, they don't "Need review"
  await expect(hostRow("billing.acme.com").getByText("in CMDB", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Asset status for billing.acme.com")).toHaveValue("");   // shown as "In CMDB"
  await expect(hostRow("billing.acme.com").getByText("ACME-482")).toBeVisible();
  await hostRow("billing.acme.com").screenshot({ path: "e2e/screenshots/triage-cmdb-host.png" });
  await page.locator("button.chip", { hasText: "Needs review" }).click();
  await expect(hostRow("billing.acme.com")).toHaveCount(0);
  await page.locator("button.chip", { hasText: /^All/ }).click();

  const filter = page.getByLabel("Ticket status");
  await filter.selectOption("closed");
  await expect(hostRow("api.acme.com").getByRole("link", { name: "ACME-502" })).toBeVisible();
  await expect(hostRow("agent.acme.com")).toHaveCount(0);
  await expect(hostRow("legacy.acme.com")).toHaveCount(0);
  await page.screenshot({ path: "e2e/screenshots/triage-ticket-filter.png", fullPage: true });

  await filter.selectOption("open");
  await expect(hostRow("agent.acme.com").getByRole("link", { name: "ACME-497" })).toBeVisible();
  await expect(hostRow("api.acme.com")).toHaveCount(0);

  await filter.selectOption("");
  await expect(hostRow("legacy.acme.com")).toHaveCount(1);
  await hostRow("legacy.acme.com").screenshot({ path: "e2e/screenshots/triage-ticket-readonly.png" });
});
