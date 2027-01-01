import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { Changes } from "../src/api";
import { card, LATEST, OLDEST } from "./helpers";

// UX plan step 9: what came back and what wasn't checked come first on Changes, and the lists with nothing in them are one line.
// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

const LINE = "Nothing new in:";
const REGRESSIONS = "Regressions: resolved before, found again (1)";
const NOT_CHECKED = "Not checked: neither fixed nor confirmed (1)";
const line = (page: Page) => page.getByTestId("changes-empty");
const titles = (page: Page) => page.locator("section.card h2").allTextContents();
const fits = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);

/** Serve the seed's changes after `edit`. */
async function serve(page: Page, edit: (c: Required<Changes>) => void) {
  await page.route("**/api/scans/*/changes*", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    edit(body);
    await route.fulfill({ response, json: body });
  });
}

const clear = (c: Required<Changes>) => {
  c.findings = { new: [], resolved: [], changed: [], not_checked: [], seen_before: [] };
  c.hosts = c.live = { added: [], removed: [] };
  c.ips = { added: [], removed: [] };
  c.ports = { opened: [], closed: [], not_checked: [], management: [] };
  c.certs = [];
  c.dns = [];
};

const fill = (c: Required<Changes>) => {
  c.hosts = c.live = { added: ["a.acme.com"], removed: ["b.acme.com"] };
  c.ips = { added: [{ ip: "192.0.2.1", hosts: ["a.acme.com"], moved: false }], removed: ["192.0.2.2"] };
  c.ports = { opened: [{ host: "a.acme.com", port: 22 }], closed: [{ host: "a.acme.com", port: 80 }], not_checked: [], management: [{ host: "a.acme.com", port: 22, service: "SSH" }] };
  c.certs = [{ domain: "acme.com", issuer: "Example CA", serial: "1", logged: "2026-12-01T00:00:00", names: ["a.acme.com"], new_issuer: true }];
  c.dns = [{ host: "a.acme.com", type: "A", value: "192.0.2.1", change: "added" }];
  c.findings.seen_before = [{ ...c.findings.resolved[0], title: "Seen before example" }];
  c.findings.changed = [{ ...c.findings.resolved[0], title: "Severity example" }];
};

test("what came back and what wasn't checked come right after the summary, and the empty lists are one line", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toBeVisible();
  expect(await titles(page)).toEqual(["Summary", REGRESSIONS, NOT_CHECKED, "New findings (1)", "Resolved with a ticket (2)"]);
  await expect(card(page, "New findings (1)")).toContainText("The regression above is new since that scan too. It isn't repeated here.");
  await expect(line(page)).toContainText(`${LINE} hosts that appeared, hosts that disappeared, newly live, no longer live, new public IP addresses, `
    + "public IP addresses no longer seen, management ports newly open, ports newly open, ports closed.");
  await expect(line(page)).toContainText("A check that was skipped or didn't finish, in either scan, also leaves its list empty.");
  await expect(page.getByText("None.", { exact: true })).toHaveCount(0);
});

test("every list empty: the summary and the line", async ({ page }) => {
  await serve(page, clear);
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toContainText(`${LINE} new findings, resolved findings, hosts that appeared,`);
  expect(await titles(page)).toEqual(["Summary"]);
});

test("no list empty: no line, and the rest keep their order", async ({ page }) => {
  await serve(page, fill);
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(card(page, "Ports closed (1)")).toBeVisible();
  expect(await titles(page)).toEqual(["Summary", REGRESSIONS, NOT_CHECKED, "New findings (1)", "Resolved with a ticket (2)",
    "Seen before: the earlier scan didn't finish their stage (1)", "Severity changed (1)", "DNS changes on existing hosts (1)",
    "Hosts that appeared (1)", "Hosts that disappeared (1)", "Newly live (1)", "No longer live (1)", "New public IP addresses (1)",
    "Public IP addresses no longer seen (1)", "New certificates (1)", "Management ports newly open (1)", "Ports newly open (1)", "Ports closed (1)"]);
  await expect(line(page)).toHaveCount(0);
});

test("findings that weren't checked keep the findings cards, and only those, out of the line", async ({ page }) => {
  await serve(page, (c) => {
    const left = c.findings.not_checked;
    clear(c);
    c.findings.not_checked = left;
  });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toContainText("ports newly open, ports closed.");
  await expect(line(page)).not.toContainText("findings");
  expect(await titles(page)).toEqual(["Summary", NOT_CHECKED, "New findings (0)", "Resolved findings (0)"]);
});

test("ports that weren't checked keep the port cards, and only those, out of the line", async ({ page }) => {
  await serve(page, (c) => {
    clear(c);
    c.ports.not_checked = [{ host: "a.acme.com", port: 22 }];
  });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toContainText(`${LINE} new findings, resolved findings, hosts that appeared,`);
  await expect(line(page)).not.toContainText("ports");
  expect(await titles(page)).toEqual(["Summary", "Management ports newly open (0)", "Ports newly open (0)", "Ports closed (0)", "Ports not checked in this scan (1)"]);
});

test("an answer without the newer lists still loads, and several regressions are counted", async ({ page }) => {
  await serve(page, (c) => {
    const back = c.findings.new.find((f) => f.regression)!;
    c.findings.new.push({ ...back, title: "Another one that came back" });
    for (const k of ["ips", "certs", "dns", "live", "ports"] as const) delete (c as Changes)[k];
    delete (c as Changes).findings!.seen_before;
  });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(card(page, "Regressions: resolved before, found again (2)")).toContainText("Another one that came back");
  await expect(card(page, "New findings (1)")).toContainText("The 2 regressions above are new since that scan too. They aren't repeated here.");
  await expect(line(page)).toContainText("ports closed.");
});

test("only regressions are new: the line doesn't deny them", async ({ page }) => {
  await serve(page, (c) => {
    const back = c.findings.new.filter((f) => f.regression);
    clear(c);
    c.findings.new = back;
  });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toContainText(`${LINE} new findings other than the regression above, resolved findings,`);
  expect(await titles(page)).toEqual(["Summary", REGRESSIONS]);
});

test("comparing with an older scan: its own lists in the same order, and no line when none is empty", async ({ page }) => {
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toBeVisible();
  await page.getByLabel("Compare with").selectOption(OLDEST);
  await expect(card(page, /^Hosts that appeared \([1-9]\d*\)$/)).toBeVisible();
  await expect(page.getByLabel("Compare with")).toHaveValue(OLDEST);
  expect((await titles(page)).map((t) => t.replace(/ \([1-9]\d*\)$/, ""))).toEqual(["Summary", "New findings", "Resolved with a ticket",
    "Resolved with no ticket", "Hosts that appeared", "Hosts that disappeared", "Newly live", "No longer live", "New public IP addresses",
    "Public IP addresses no longer seen", "Management ports newly open", "Ports newly open", "Ports closed"]);
  await expect(line(page)).toHaveCount(0);
});

test("no earlier scan, or a failed load: no line that says nothing is new", async ({ page }) => {
  await page.goto(`/scans/${OLDEST}?tab=changes`);
  await expect(page.getByText(/No earlier finished scan of this domain/)).toBeVisible();
  await expect(line(page)).toHaveCount(0);
  await page.route("**/api/scans/*/changes*", (route) => route.fulfill({ status: 500, json: { error: "boom" } }));
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(page.getByRole("alert").filter({ hasText: "Couldn't load the changes" })).toBeVisible();
  await expect(line(page)).toHaveCount(0);
});

test("fits a phone, with all lists empty, some or none", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/scans/${LATEST}?tab=changes`);
  await expect(line(page)).toBeVisible();
  await fits(page);
  for (const [edit, seen] of [[clear, line(page)], [fill, card(page, "Ports closed (1)")]] as const) {
    await page.unrouteAll({ behavior: "wait" });
    await serve(page, edit);
    await page.reload();
    await expect(seen).toBeVisible();
    await fits(page);
  }
});

for (const scheme of ["light", "dark"] as const) for (const color of ["classic", "amber", "emerald", "violet"]) {
  test(`axe: Changes, ${color} ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.addInitScript(([c, s]) => {
      localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: c, rail: "hover", work: false }));
      localStorage.setItem("asm-theme", s);
    }, [color, scheme]);
    await page.goto(`/scans/${LATEST}?tab=changes`);
    await expect(line(page)).toBeVisible();
    const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
  });
}
