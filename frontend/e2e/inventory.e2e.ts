import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { LATEST } from "./helpers";

// #99: Inventory → Assets reads one way per column, colours technology and ports by their worst open finding,
// and a row opens the host's drawer, with the same host evidence Triage shows. Read-only against the latest seeded scan.

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

const openInventory = async (page: Page) => {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await expect(page.locator("table.assets tbody tr").first()).toBeVisible();   // allInnerTexts() below doesn't wait
};
const assetRow = (page: Page, h: string) =>
  page.locator("table.assets tbody tr", { has: page.getByText(h, { exact: true }) }).first();
const drawer = (page: Page) => page.getByRole("dialog", { name: "Detail" });
const hostButton = (page: Page, h: string) => page.locator("main").getByRole("button", { name: h, exact: true }).first();
const findingsList = (page: Page) => drawer(page).locator(".dsec", { has: page.getByRole("heading", { name: /^Findings (on this host|at this address)/ }) });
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
  const names = async (l: Locator) => (await l.allInnerTexts()).map((t) => t.replace(/\s+/g, " ").replace(/ \(\d+ instances\)/, "").trim().toLowerCase()).sort();
  const serious = (await names(findingsList(page).locator("button.reflink"))).filter((t) => /^(critical|high|medium) /.test(t));   // Triage lists these three
  expect(serious.length).toBeGreaterThan(0);

  await page.goto(`/scans/${LATEST}?tab=triage`);
  const row = page.locator("tr", { has: page.getByLabel("Asset status for billing.acme.com") });
  await row.getByRole("button", { name: "Evidence ▸" }).click();
  const triage = page.locator("tr.triage-detail-row");
  expect(await evidenceIn(triage)).toEqual(inDrawer);
  expect(await names(triage.locator(".td-findings li"))).toEqual(serious);

  // a finding in the drawer opens the finding itself
  await page.locator("nav button.section", { hasText: "Inventory" }).click();
  await assetRow(page, "billing.acme.com").click();
  const first = findingsList(page).locator("button.reflink").first();
  const title = await first.locator("span").last().innerText();
  await first.click();
  await expect(drawer(page).locator(".drawer-crumbs .cur")).toHaveText(/finding$/);
  await expect(drawer(page).locator(".dtitle")).toContainText(title);
  await expect(drawer(page).locator("button:focus")).toHaveCount(1);   // the button that was pressed is gone: focus stays in the drawer
  await drawer(page).getByRole("button", { name: "‹ Back" }).click();
  await expect(drawer(page).locator(".dtitle")).toHaveText("billing.acme.com");
  await expect(drawer(page).getByRole("button", { name: "Close" })).toBeFocused();
});

test("going from one finding to another keeps focus in the drawer", async ({ page }) => {
  await openInventory(page);
  await assetRow(page, "staging.acme.com").click();
  await findingsList(page).locator("button", { hasText: "Application Error Disclosure" }).click();
  await drawer(page).getByRole("button", { name: /agent\.acme\.com/ }).and(page.getByTitle("Open this instance")).click();
  await expect(drawer(page).locator(".drawer-crumbs .cur")).toHaveText(/finding$/);
  await expect(drawer(page).getByRole("button", { name: "Close" })).toBeFocused();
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
  await expect(findingsList(page).getByRole("heading")).toHaveText(`Findings at this address (${n})`);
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

/** The latest scan's assets with some changed or added, for shapes the seed doesn't have. */
const withAssets = (page: Page, change: (assets: Record<string, unknown>[]) => void) =>
  page.route(`**/api/scans/${LATEST}/assets`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    change(body.assets);
    await route.fulfill({ response: r, json: body });
  });

test("an IP that is itself an asset still lists the hosts on it, and its count agrees", async ({ page }) => {
  const ip = "203.0.113.30";
  await withAssets(page, (as) => as.push({ ...as.find((a) => a.host === "mail.acme.com"), host: ip, ips: [ip] }));
  await page.route(`**/api/scans/${LATEST}/ips`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    Object.assign(body.ips.find((x: { ip: string }) => x.ip === ip), { hosts: [ip, "billing.acme.com"], host_count: 2 });
    await route.fulfill({ response: r, json: body });
  });
  await page.goto(`/scans/${LATEST}?tab=ips`);
  const count = page.locator("table tbody tr", { hasText: ip }).getByRole("button", { name: /^\d+ findings?$/ });
  const n = parseInt(await count.innerText(), 10);
  await count.click();
  await expect(findingsList(page).getByRole("heading")).toHaveText(`Findings at this address (${n})`);
  await expect(drawer(page).getByRole("heading", { name: "Resolves for 1 host" })).toBeVisible();
  await expect(drawer(page).getByRole("heading", { name: "Summary" })).toBeVisible();
  await expect(drawer(page).getByRole("button", { name: "Open in Findings ›" })).toBeVisible();   // an asset can be searched for by name
});

test("the drawer shows a listed port the check didn't confirm, and keeps risky ports red", async ({ page }) => {
  await withAssets(page, (as) => {
    const a = as.find((x) => x.host === "mail.acme.com")!;
    Object.assign(a, { ports: [25, 587, 3389], risky_ports: [25, 3389], ports_confirmed: [25], evidence: { ...(a.evidence as object), ports: [25], port_severity: {} } });
  });
  await openInventory(page);
  await assetRow(page, "mail.acme.com").click();
  const listed = drawer(page).locator(".kv .k", { hasText: "Listed, not confirmed" }).locator("+ div");
  await expect(listed.getByRole("button")).toHaveText(["587", "3389"]);
  await expect(listed.getByRole("button", { name: "3389" })).toHaveClass(/tone-bad/);
  await expect(drawer(page).locator(".td-row", { hasText: "Open ports" }).getByRole("button", { name: "25" })).toHaveClass(/tone-bad/);
});

test("counts are fetched again when you change tab while the scan runs", async ({ page }) => {
  await page.route(`**/api/scans/${LATEST}/candidates`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    body.scan.status = "running";
    await route.fulfill({ response: r, json: body });
  });
  await page.goto(`/scans/${LATEST}?tab=ips`);
  await page.locator("button.step-btn", { hasText: "Results" }).click();
  await expect(page.getByText("The scan is still running")).toBeVisible();
  const row = page.locator("table tbody tr", { hasText: "203.0.113.90" });
  await expect(row.getByText("none", { exact: true })).toBeVisible();
  await page.route(`**/api/scans/${LATEST}/findings`, async (route) => {   // a stage finishes and adds a finding
    const r = await route.fetch(), body = await r.json();
    body.findings.push({ ...body.findings[0], id: 9999, host: "mail.acme.com", hosts: ["mail.acme.com"], hosts_resolved: [], status: "observation" });
    await route.fulfill({ response: r, json: body });
  });
  await page.getByRole("tab", { name: "DNS" }).click();
  await page.getByRole("tab", { name: "IPs" }).click();
  await expect(row.getByRole("button", { name: "1 finding" })).toBeVisible();
});

test("when the scan ends, rows and counts refresh together and keep the search and sort", async ({ page }) => {
  let ended = false;
  const change = (path: string, edit: (body: any) => void) => page.route(`**/api/scans/${LATEST}/${path}`, async (route) => {   // eslint-disable-line @typescript-eslint/no-explicit-any
    const r = await route.fetch(), body = await r.json();
    edit(body);
    await route.fulfill({ response: r, json: body });
  });
  await change("candidates", (b) => { b.scan.status = ended ? "completed" : "running"; });
  await change("assets", (b) => { if (ended) b.assets.push({ ...b.assets[0], host: "new.acme.com" }); });
  await change("ips", (b) => { if (ended) b.ips.push({ ...b.ips[0], ip: "203.0.113.200", hosts: ["new.acme.com"] }); });
  await change("dns", (b) => { if (ended) b.records.push({ host: "new.acme.com", rtype: "A", value: "203.0.113.200" }); });
  await change("findings", (b) => { if (ended) b.findings.push({ ...b.findings[0], id: 9999, host: "new.acme.com", hosts: ["new.acme.com"], hosts_resolved: [], status: "observation" }); });
  for (const [tab, box, th] of [["assets", "Search this scan by host, IP or technology", ""], ["ips", "Search IPs", "Hosts"], ["dns", "Filter DNS records", "Host"]]) {
    ended = false;
    await page.goto(`/scans/${LATEST}?tab=${tab}`);
    await page.locator("button.step-btn", { hasText: "Results" }).click();
    const rows = page.locator("main table tbody tr");
    await page.getByLabel(box).fill("e");
    if (th) await page.locator("main th", { hasText: th }).first().getByRole("button").click();
    await expect(rows.first()).toBeVisible();
    await expect(rows.filter({ hasText: "new.acme.com" })).toHaveCount(0);
    ended = true;
    await expect(rows.filter({ hasText: "new.acme.com" })).toHaveCount(1, { timeout: 10_000 });   // the page asks every 4 seconds
    await expect(page.getByLabel(box)).toHaveValue("e");
    if (th) await expect(page.locator("main th", { hasText: th }).first()).not.toHaveAttribute("aria-sort", "none");
    if (tab === "ips") await expect(rows.filter({ hasText: "new.acme.com" }).getByRole("button", { name: "1 finding" })).toBeVisible();
  }
});

test("an answer asked for before the last stage saved is not kept when the scan ends", async ({ page }) => {
  let ended = false, asked = 0, release = () => {};
  const held = new Promise<void>((r) => { release = r; });
  await page.route(`**/api/scans/${LATEST}/candidates`, async (route) => {
    const r = await route.fetch(), body = await r.json();
    body.scan.status = ended ? "completed" : "running";
    await route.fulfill({ response: r, json: body });
  });
  await page.route(`**/api/scans/${LATEST}/findings`, async (route) => {
    const r = await route.fetch(), body = await r.json(), last = ended;
    asked++;
    if (!last) await held;
    else body.findings.push({ ...body.findings[0], id: 9999, title: "From the last stage", group: "From the last stage", issue: "last", hosts_resolved: [], status: "observation" });
    await route.fulfill({ response: r, json: body });
  });
  await page.goto(`/scans/${LATEST}?tab=findings`);
  await page.locator("button.step-btn", { hasText: "Results" }).click();
  await expect(page.getByText("The scan is still running")).toBeVisible();
  await expect.poll(() => asked).toBe(1);
  ended = true;
  await expect(page.getByText("The scan is still running")).toHaveCount(0, { timeout: 10_000 });   // the page asks every 4 seconds
  release();
  await expect(page.getByRole("button", { name: "From the last stage" })).toBeVisible();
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
  const legacy = assetRow(page, "legacy.acme.com");   // no ports or technology: no bare label for them
  await expect(legacy.locator("td[data-label='Ports']")).toBeHidden();
  await expect(legacy.locator("td[data-label='Hosting']")).toBeVisible();
  // wide tables scroll inside their wrapper rather than widening the page (#81 covers the rest of the phone layout)
  const wrap = page.locator(".table-wrap").first();
  const box = await wrap.boundingBox();
  expect(box!.x + box!.width).toBeLessThanOrEqual(390 + 1);
});
