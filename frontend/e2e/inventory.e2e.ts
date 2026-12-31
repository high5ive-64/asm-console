import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #99: Inventory → Assets reads one way per column, colours technology and ports by their worst open finding,
// and a row opens the host's drawer, with the same host evidence Triage shows. Read-only against the latest seeded scan.

const openInventory = async (page: Page) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await expect(page.locator("table.assets tbody tr").first()).toBeVisible();   // allInnerTexts() below doesn't wait
};
const assetRow = (page: Page, h: string) =>
  page.locator("table.assets tbody tr", { has: page.getByText(h, { exact: true }) }).first();
const drawer = (page: Page) => page.getByRole("dialog", { name: "Detail" });
const hostButton = (page: Page, h: string) => page.locator("main").getByRole("button", { name: h, exact: true }).first();
const findingsList = (page: Page) => drawer(page).locator(".dsec", { has: page.getByRole("heading", { name: /^Findings on this host/ }) });
/** The evidence rows (label and value), without Triage's own findings list: the drawer lists findings itself. */
const evidenceIn = async (scope: Locator) => (await scope.locator(".td-row").allInnerTexts()).filter((t) => !/^Findings\b/i.test(t));

test("asset rows use one chip format, toned by the worst open finding", async ({ page }) => {
  await openInventory(page);
  const heads = await page.locator("table.assets thead th").allInnerTexts();
  expect(heads.map((h) => h.trim()).filter(Boolean)).toEqual(["Host", "Risk", "Technology", "Ports", "TLS", "Asset status", "Hosting"]);

  const billing = assetRow(page, "billing.acme.com");
  await expect(billing.locator(".chip", { hasText: /^5432$/ })).toHaveClass(/tone-bad/);                 // PostgreSQL exposed (high)
  await expect(billing.locator(".chip", { hasText: "Spring Framework" })).toHaveClass(/tone-bad/);      // KEV CVE (high)
  await expect(billing).toContainText("203.0.113.30 · 200");                                         // IP and status under the host
  // vpn's certificate ends 2026-12-21: under 30 days left (warn), or expired (bad) once that date passes
  const vpnTls = assetRow(page, "vpn.acme.com").locator(".chip", { hasText: /d left|expired/ });
  await expect(vpnTls).toHaveClass(/tone-(warn|bad)/);
  await page.screenshot({ path: "e2e/screenshots/inventory-list.png", fullPage: true });
});

test("the host drawer shows the same evidence and findings as Triage", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "billing.acme.com").click();
  await expect(drawer(page).getByText("Chip colour: the worst open finding")).toBeVisible();
  await expect(drawer(page).getByRole("button", { name: "Set asset status" })).toBeVisible();
  await drawer(page).screenshot({ path: "e2e/screenshots/inventory-detail.png" });
  const inDrawer = await evidenceIn(drawer(page));
  expect(inDrawer.length).toBeGreaterThan(0);
  const serious = await findingsList(page).locator(".rk", { hasText: /critical|high|medium/i }).count();

  await page.goto(`/scans/${LATEST}?tab=triage`);
  const row = page.locator("tr", { has: page.getByLabel("Asset status for billing.acme.com") });
  await row.getByRole("button", { name: "Evidence ▸" }).click();
  const triage = page.locator("tr.triage-detail-row");
  expect(await evidenceIn(triage)).toEqual(inDrawer);
  await expect(triage.locator(".td-findings li")).toHaveCount(serious);   // Triage lists critical, high and medium

  // a finding in the drawer opens the finding itself
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await assetRow(page, "billing.acme.com").click();
  await findingsList(page).locator("button.reflink").first().click();
  await expect(drawer(page).getByText(/spring_framework|PostgreSQL/).first()).toBeVisible();
});

test("a host opens from the keyboard, and closing the drawer returns focus to its row", async ({ page }) => {
  await openInventory(page);
  const host = hostButton(page, "billing.acme.com");
  for (const key of ["Enter", "Space"]) {
    await host.focus();
    await page.keyboard.press(key);
    await expect(drawer(page).locator(".dtitle")).toHaveText("billing.acme.com");
    await expect(drawer(page).getByRole("button", { name: "Close" })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(drawer(page)).toHaveCount(0);
    await expect(host).toBeFocused();
  }
  await assetRow(page, "billing.acme.com").locator("td").last().click();   // the mouse can use the whole row
  await expect(drawer(page)).toBeVisible();
  await drawer(page).getByRole("button", { name: "Close" }).click();
  await expect(host).toBeFocused();
  await expect(page.locator("table.assets tr[role=button]")).toHaveCount(0);   // a row is a row, with one button in it
});

test("the asset search filters as you type", async ({ page }) => {
  await openInventory(page);
  const rows = page.locator("table.assets tbody tr");
  const all = await rows.count();
  const search = page.getByLabel("Search this scan by host, IP or technology");
  await search.pressSequentially("billing");          // no Enter
  await expect(rows).toHaveCount(1);
  await expect(page).toHaveURL(/[?&]q=billing\b/);
  await search.fill("");
  await expect(rows).toHaveCount(all);
});

test("the picture column shows only when a host has a screenshot", async ({ page }) => {
  await openInventory(page);
  await expect(page.locator("table.assets thead th")).toHaveCount(7);   // the seed has none
  await expect(page.locator("table.assets .thumb")).toHaveCount(0);
  await page.route(`**/api/scans/${LATEST}/assets`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    body.assets.find((a: { host: string }) => a.host === "billing.acme.com").screenshot = "shots/billing.png";
    await route.fulfill({ response: r, json: body });
  });
  await page.reload();
  await expect(page.locator("table.assets thead th")).toHaveCount(8);
  await expect(page.locator("table.assets img.thumb")).toHaveCount(1);
  await page.getByLabel("Search this scan by host, IP or technology").fill("vpn");
  await expect(page.locator("table.assets thead th")).toHaveCount(8);   // filtering doesn't move the columns
});

test("IPs count the open findings on each address and link to them", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=ips`);
  const row = page.locator("table tbody tr", { hasText: "203.0.113.30" });
  const count = row.getByRole("button", { name: /^\d+ findings?$/ });
  const n = parseInt(await count.innerText(), 10);
  expect(n).toBeGreaterThan(0);
  await count.click();
  await expect(drawer(page).locator(".dtitle")).toHaveText("203.0.113.30");
  await expect(findingsList(page).getByRole("heading")).toHaveText(`Findings on this host (${n})`);
  await expect(findingsList(page).locator("button.reflink")).toHaveCount(n);
  await page.keyboard.press("Escape");
  await expect(count).toBeFocused();
  await page.screenshot({ path: "e2e/screenshots/inventory-ips.png", fullPage: true });

  await row.locator("td").last().click();             // the row itself opens the host at that address
  await expect(drawer(page).locator(".dtitle")).toHaveText("billing.acme.com");
  await page.keyboard.press("Escape");
  await expect(hostButton(page, "billing.acme.com")).toBeFocused();

  await row.getByRole("button", { name: "Details of 203.0.113.30" }).click();   // a control in the row does only its own job
  await expect(page.locator("tr.detail-row")).toBeVisible();
  await expect(drawer(page)).toHaveCount(0);
});

test("IPs say so when the findings can't be loaded, instead of counting none", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/findings`, (r) => r.fulfill({ status: 500, json: { error: "boom" } }));
  await page.goto(`/scans/${LATEST}?tab=ips`);
  await expect(page.getByText("The findings couldn't be loaded, so they aren't counted here.")).toBeVisible();
  await expect(page.locator("table tbody").getByText("none", { exact: true })).toHaveCount(0);
  await hostButton(page, "billing.acme.com").click();
  await expect(drawer(page).getByText("The findings couldn't be loaded.")).toBeVisible();   // nor does the drawer say there are none
  await expect(drawer(page).getByText("No open findings on this host.")).toHaveCount(0);
});

test("an IP with several hosts opens the address, not one of its hosts", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/ips`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    Object.assign(body.ips.find((x: { ip: string }) => x.ip === "203.0.113.30"), { hosts: ["billing.acme.com", "portal.acme.com"], host_count: 2 });
    await route.fulfill({ response: r, json: body });
  });
  await page.goto(`/scans/${LATEST}?tab=ips`);
  await page.getByRole("button", { name: "2 hosts" }).click();
  await expect(drawer(page).locator(".dtitle")).toHaveText("203.0.113.30");
  await expect(drawer(page).getByRole("button", { name: "Open in Findings ›" })).toHaveCount(0);   // Findings can't be searched by address
});

test("DNS marks the records an open finding is about and links to it", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=dns`);
  const cname = page.locator("table tbody tr", { hasText: "acme-legacy.herokuapp.com" });
  const mark = cname.getByRole("button", { name: "Possible takeover" });
  await expect(mark).toBeVisible();
  await expect(page.locator("table tbody tr", { hasText: "v=spf1" }).getByRole("button", { name: "SPF over the lookup limit" })).toBeVisible();
  await expect(page.locator("table tbody tr", { hasText: "203.0.113.30" }).getByRole("button")).toHaveCount(1);   // its host only: a port finding isn't about the record
  await expect(page.getByText("No mark doesn't mean a record is safe.")).toBeVisible();
  await page.screenshot({ path: "e2e/screenshots/inventory-dns.png", fullPage: true });

  await mark.click();
  await expect(drawer(page).getByText(/Dangling CNAME/).first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(mark).toBeFocused();

  await cname.locator("td").nth(1).click();
  await expect(drawer(page).locator(".dtitle")).toHaveText("legacy.acme.com");
  await page.keyboard.press("Escape");
  await expect(hostButton(page, "legacy.acme.com")).toBeFocused();
  await page.getByLabel("Filter DNS records").pressSequentially("herokuapp");
  await expect(page.locator("table tbody tr")).toHaveCount(1);
});

test("a finding naming several hosts is on each host's list, not only its first (#101)", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "portal.acme.com").click();   // CSP names www, portal, api and billing; www is its first host
  await expect(findingsList(page).locator("button", { hasText: "Content Security Policy" })).toBeVisible();
});

test("a host already resolved within a shared finding drops it from its open list (#139)", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "api.acme.com").click();   // api's ticket is closed in the seed: CSP is resolved on api only
  await expect(findingsList(page)).toBeVisible();
  await expect(findingsList(page).locator("button", { hasText: "Content Security Policy" })).toHaveCount(0);
});

test("a CVE colours the technology its CPE names, even when the product names differ (#102)", async ({ page }) => {
  await openInventory(page);
  // the PAN-OS CVE's CPE vendor (paloaltonetworks) is GlobalProtect's; its title never says "GlobalProtect"
  const gp = assetRow(page, "vpn.acme.com").locator(".chip", { hasText: "Palo Alto GlobalProtect" });
  await expect(gp).toHaveClass(/tone-bad/);
  await expect(gp).toHaveAttribute("title", "Worst open finding about it: critical (vendor match)");
  await assetRow(page, "vpn.acme.com").click();
  const chip = drawer(page).locator(".chip", { hasText: "Palo Alto GlobalProtect" });
  await expect(chip).toHaveClass(/tone-bad/);
  await drawer(page).screenshot({ path: "e2e/screenshots/cpe-vpn-1280.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  await drawer(page).screenshot({ path: "e2e/screenshots/cpe-vpn-390.png" });
});

test("the list stays inside the page at phone width and in the dark theme", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openInventory(page);
  await page.screenshot({ path: "e2e/screenshots/inventory-dark.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "e2e/screenshots/inventory-390.png", fullPage: true });
  // wide tables scroll inside their wrapper rather than widening the page (#81 covers the rest of the phone layout)
  const wrap = page.locator(".table-wrap").first();
  const box = await wrap.boundingBox();
  expect(box!.x + box!.width).toBeLessThanOrEqual(390 + 1);
});
