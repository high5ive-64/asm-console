import { expect, Page, test } from "@playwright/test";
import { LATEST } from "./helpers";

// A finding's Detail tab answers four questions in order (real here, how bad, how used, how to fix) beside an urgency card, and its
// Triage tab opens with the actions still required. Nothing here saves: the "not affected" form is only opened and refused.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "amber", rail: "hover", work: false })));
});

async function openFinding(page: Page) {
  await page.goto(`/scans/${LATEST}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.locator("button.fgroup-toggle", { hasText: /pan-os/i }).click();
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
  const form = q.getByRole("form", { name: /as false positive/ });
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect(form.getByRole("alert")).toHaveText("Choose a reason.");
  await form.getByRole("radio", { name: /The fix is already in/ }).check();
  await form.getByRole("button", { name: "Mark false positive" }).click();
  await expect(form.getByRole("alert")).toHaveText("Say what you checked.");      // a known-exploited finding is top priority
  await form.getByRole("button", { name: "Cancel" }).click();
  await expect(form).toHaveCount(0);
  await expect(open).toBeFocused();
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

test("a CVE scored only with CVSS v4 shows that score, the vendor's versions, CISA's assessment and the fix links (#407)", async ({ page }) => {
  await page.route(/\/api\/scans\/[^/]+\/findings\/\d+$/, async (route) => {
    const r = await route.fetch();
    const body = await r.json();
    const fact = {
      cve: "CVE-2026-1234", cvss: null, severity: null, vector: null, cwes: [], published: null, summary: null, exploits: 0, kev: null, fixed_in: [],
      affected: [{ product: "Gateway", range: "from 1.0, before 2.0" }], affected_by: "vendor", cvss4: { score: 8.7, severity: "HIGH", vector: null },
      ssvc: { exploitation: "poc", automatable: "yes", technicalImpact: "total" }, links: [{ kind: "Patch", url: "https://acme.example/patch" }], status: "Awaiting Analysis",
    };
    return route.fulfill({ response: r, json: { ...body, cvss: null, cves: [fact.cve], cve_facts: [fact] } });
  });
  const view = await openFinding(page);
  const bad = view.getByRole("region", { name: "How bad is it?" });
  await expect(bad.locator(".fv-tile").first()).toHaveText(/CVSS v48\.7high, not in the risk score/);
  await expect(bad.getByText("public exploit code, can be automated, full control")).toBeVisible();
  await expect(bad.getByText(/hasn't fully analysed/)).toBeVisible();
  await expect(bad.getByRole("link", { name: "Patch (acme.example)" })).toHaveAttribute("href", "https://acme.example/patch");
  await expect(view.getByRole("region", { name: "Is it real here?" }).getByText(/from the vendor/)).toBeVisible();
  await view.screenshot({ path: "e2e/screenshots/finding-nvd-details.png" });
  await page.unrouteAll({ behavior: "wait" });
});

test("the header command shows only for a product whose version a header carries, at an address the scan read it from (#519)", async ({ page }) => {
  let title = "", over = {};
  await page.route(/\/api\/scans\/[^/]+\/findings\/\d+$/, async (route) => {
    const r = await route.fetch();
    const body = await r.json();
    return route.fulfill({ response: r, json: { ...body, ...(title ? { title } : {}) } });
  });
  await page.route("**/triage/brief?*", async (route) => {
    const r = await route.fetch();
    const b = await r.json();
    return route.fulfill({ response: r, json: { ...b, asset: { ...b.asset, is_live: true, cdn: false, third_party: false, web_url: `https://${b.host}/`, ...over } } });
  });
  const view = await openFinding(page);
  const light = view.locator(".fv-lights li", { hasText: /^Reachable/ });   // read from the brief, so the command could show by now
  await expect(light).not.toContainText("Unknown");
  await expect(view.getByText("Confirm it yourself.")).toBeVisible();
  await expect(view.locator(".fv-cmd")).toHaveCount(0);                     // PAN-OS
  title = "Known-exploited vulnerability for f5 nginx 1.18.0: CVE-2021-23017";
  await page.reload();
  await expect(view.locator(".fv-cmd code")).toHaveText(/^curl -sSI https:\/\/\S+\/ \| grep -iE 'server\|x-powered-by'$/);
  await expect(view.getByText(/backported fix.*check the installed package/)).toBeVisible();
  for (over of [{ cdn: true }, { third_party: true }, { web_url: "http://vpn.acme.com/" }, { web_url: "https://vpn.acme.com:8443/" }]) {
    await page.reload();
    await expect(light).not.toContainText("Unknown");
    await expect(view.getByText("Confirm it yourself.")).toBeVisible();
    await expect(view.locator(".fv-cmd"), JSON.stringify(over)).toHaveCount(0);
  }
  await page.unrouteAll({ behavior: "wait" });
});
