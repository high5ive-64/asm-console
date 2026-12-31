import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card, LATEST, OLDEST } from "./helpers";

// a test can end while a mock is still reading the server's reply (#346)
test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));

/** A finished scan opens on its results; the setup stepper (with the Run step) sits behind "Scan setup". */
async function openRunStep(page: Page) {
  await page.getByRole("button", { name: /Scan setup/ }).click();
  await page.locator("button.step-btn", { hasText: "Run" }).click();
}

test("the Run page says why re-runs are blocked and disables them (#62)", async ({ page }) => {
  await page.goto(`/scans/${OLDEST}`);   // server.mjs expired this scan's approval
  await openRunStep(page);
  await expect(page.getByText(/Re-runs are blocked: authorisation expired on 2020-01-01/)).toBeVisible();
  await expect(page.getByRole("button", { name: /Retry all/ })).toBeDisabled();
});

test("a scan with a valid approval has no block on the Run page", async ({ page }) => {
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await expect(page.getByText("Re-runs are blocked")).toHaveCount(0);
});

const NEEDS_CONFIRM = "this run sends active traffic (example stage); confirm it explicitly";

/** Answer launch requests like the server does without and with confirm=active. Nothing reaches the real app. */
async function needsConfirm(page: Page, url: string): Promise<string[]> {
  const sent: string[] = [];
  await page.route(url, (route) => {
    const q = new URL(route.request().url()).search;
    sent.push(q);
    return q.includes("confirm=active")
      ? route.fulfill({ status: 202, json: { ok: true } })
      : route.fulfill({ status: 428, json: { error: NEEDS_CONFIRM } });
  });
  return sent;
}

test("declining the active-traffic card sends nothing more (#288)", async ({ page }) => {
  const sent = await needsConfirm(page, `**/api/scans/${LATEST}/rerun*`);
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await page.getByRole("button", { name: "Retry all" }).click();
  await page.getByRole("button", { name: "Click again: re-run every stage" }).click();
  const ask = card(page, "This will send active traffic");
  await expect(ask).toContainText(NEEDS_CONFIRM);
  await ask.getByRole("button", { name: "Don't start" }).click();
  await expect(ask).toHaveCount(0);
  expect(sent).toEqual([""]);
});

test("confirming repeats the request with confirm=active and keeps its query (#288)", async ({ page }) => {
  const sent = await needsConfirm(page, `**/api/scans/${LATEST}/stages/bbot_light/retry*`);
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await page.getByText(/^\d+ stages finished, no gaps reported$/).click();
  await page.getByRole("button", { name: "Re-read output" }).click();
  await card(page, "This will send active traffic").getByRole("button", { name: "Confirm and start" }).click();
  await expect.poll(() => sent).toEqual(["?reuse=1", "?reuse=1&confirm=active"]);
});

/** The seeded scans have all run; show the latest as it is at another status, such as before its first start. */
async function showAs(page: Page, status: string) {
  await page.route(`**/api/scans/${LATEST}/candidates`, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, scan: { ...body.scan, status } } });
  });
}

test("Options marks SpiderFoot active only outside its passive use case (#293)", async ({ page }) => {
  await showAs(page, "scope_confirmed");
  await page.goto(`/scans/${LATEST}`);
  const stage = page.locator("label.source", { hasText: "SpiderFoot (optional sidecar)" });
  await stage.getByRole("checkbox").check();
  await expect(stage).not.toContainText("active · off by default");
  await page.getByLabel("Use case").selectOption("footprint");
  await expect(stage).toContainText("active · off by default");
});

/** Change what the stages endpoint says about the latest scan. */
async function stagesAs(page: Page, scan: Record<string, unknown>, stages: Record<string, Record<string, unknown>> = {}) {
  await page.route(`**/api/scans/${LATEST}/stages`, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, ...scan, stages: body.stages.map((s: { key: string }) => ({ ...s, ...stages[s.key] })) } });
  });
}

test("a finished scan's Run page opens with Ready to review, then what didn't run, then the finished stages folded", async ({ page }) => {
  await stagesAs(page, { status: "completed_with_errors" }, { tls: { status: "failed", summary: { error: "tlsx exited with code 2" } } });
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  const ready = page.locator("section.card").first();
  await expect(ready.getByRole("heading", { name: "Ready to review" })).toBeVisible();
  await expect(ready).toContainText(/\d+ stages finished, 1 of them with gaps\. 1 failed or stopped early and \d+ didn't run, so what they look for is unknown, not clean\./);

  const groups = page.locator(".stage-group");
  await expect(groups.locator("h3")).toHaveText([/^Failed \(1\)$/, /^Finished, but with gaps \(1\)$/, /^Turned off for this scan \(\d+\)$/, /^Skipped \(\d+\)$/, /^Added to the app since this scan \(\d+\)$/]);
  await expect(groups.first()).toContainText("tlsx exited with code 2");                     // why
  await expect(groups.first()).toContainText("Their results may be missing or incomplete");  // what that means
  await expect(groups.nth(3)).toContainText("Skipped: no cloudlist upload and no cloud keys saved");

  const done = page.locator("details .stage-row.st-done");
  await expect(done.first()).toBeHidden();
  await page.getByText(/^\d+ stages finished, no gaps reported$/).click();
  await expect(done.first()).toBeVisible();
  const total = (await (await page.request.get(`/api/scans/${LATEST}/stages`)).json()).stages.length;
  await expect(page.locator(".stage-row")).toHaveCount(total);                               // grouping loses no stage

  await ready.getByRole("button", { name: "Open the results" }).click();
  await expect(page.getByText("Security posture", { exact: true })).toBeVisible();
});

test("a scan in progress keeps its one list in running order, with nothing folded or called ready", async ({ page }) => {
  await showAs(page, "running");
  await stagesAs(page, { status: "running", finished_at: null }, { tls: { status: "running", finished_at: null } });
  await page.goto(`/scans/${LATEST}`);
  await expect(page.getByRole("heading", { name: /^Scanning: 1 stage running/ })).toBeVisible();
  const stages: { title: string }[] = (await (await page.request.get(`/api/scans/${LATEST}/stages`)).json()).stages;
  await expect(page.getByText(/\d+ of \d+ stages finished · started/)).toBeVisible();
  await expect(page.locator(".stage-rows")).toHaveCount(1);
  await expect(page.locator(".stage-row .stage-main strong")).toHaveText(stages.map((s) => s.title));
  await expect(page.locator(".stage-row.st-done").first()).toBeVisible();
  await expect(page.getByText("Ready to review")).toHaveCount(0);
});

test("Options groups stages by traffic, active last, and grouping selects nothing", async ({ page }) => {
  await showAs(page, "scope_confirmed");
  const saved: { stages: string[] }[] = [];
  await page.route(`**/api/scans/${LATEST}/options`, (route) => {   // caught here, so the shared scan keeps its options
    if (route.request().method() !== "PUT") return route.fallback();
    saved.push(route.request().postDataJSON());
    return route.fulfill({ json: { ok: true } });
  });
  const before = await (await page.request.get(`/api/scans/${LATEST}/options`)).json();
  await page.goto(`/scans/${LATEST}`);
  const groups = page.locator(".traffic-group");
  await expect(groups.locator("h3")).toHaveText([/^Nothing sent to your hosts/, /^Mostly DNS lookups/, /^Ordinary requests/, /^Active: sends test traffic/]);
  await expect.poll(() => saved.length).toBe(1);
  expect(saved[0]).toEqual(before.options);                                                // what is sent is what was saved

  // two of the DNS stages send more than lookups, and say so
  const dns = groups.nth(1);
  await expect(dns).toContainText("Subdomain takeover also fetches web pages from hosts whose DNS looks open to takeover, and its deep check (on by default) sends a few more to your live hosts");
  await expect(dns).toContainText("connects to your mail servers only if you turn on its STARTTLS test");
  const chip = (title: string) => dns.locator("label.source", { hasText: title }).locator(".tag").first();
  await expect(chip("DNS record snapshot")).toHaveText("DNS only");
  await expect(chip("Subdomain takeover")).toHaveText("DNS and a few web requests");
  await expect(chip("Email security")).toHaveText("DNS and policy files");
  await page.getByLabel("Test STARTTLS on your mail servers").check();
  await expect(chip("Email security")).toHaveText("DNS, policy files and mail servers");
  await page.getByLabel("Test STARTTLS on your mail servers").uncheck();
  await page.getByLabel(/^Deep check: run baddns/).uncheck();
  await expect(chip("Subdomain takeover")).toHaveText("DNS and a few web requests");   // dnsReaper fetches pages with or without the deep check
  await page.getByLabel(/^Deep check: run baddns/).check();
  await expect.poll(() => saved.at(-1)).toEqual(before.options);
  saved.length = 1;

  const active = groups.last();
  const titles = before.stages.filter((s: { traffic: string }) => s.traffic === "active").map((s: { title: string }) => s.title);
  await expect(active.locator(".source-head strong")).toHaveText(titles);
  await expect(active.getByRole("checkbox")).toHaveCount(titles.length);                    // one box a stage, and no "select all"
  await expect(active.getByRole("checkbox", { checked: true })).toHaveCount(0);
  await expect(groups.getByRole("button")).toHaveCount(0);

  await active.locator("label.source", { hasText: "Confirm open ports" }).getByRole("checkbox").check();
  await expect.poll(() => saved.length).toBe(2);
  expect(saved[1]).toEqual({ ...before.options, stages: [...before.options.stages, "port_check"] });
});

test("a stage moves to the Active group when its switch is turned on, and stays as ticked", async ({ page }) => {
  await showAs(page, "scope_confirmed");
  await page.route(`**/api/scans/${LATEST}/options`, (route) => (route.request().method() === "PUT" ? route.fulfill({ json: { ok: true } }) : route.fallback()));
  await page.goto(`/scans/${LATEST}`);
  const active = page.locator(".traffic-group").last();
  const zap = page.locator("label.source", { hasText: "Web hygiene (ZAP passive)" });
  await expect(zap.getByRole("checkbox")).toBeChecked();
  const count = await active.getByRole("checkbox").count();
  await expect(active.locator("label.source", { hasText: "Web hygiene" })).toHaveCount(0);

  await page.getByLabel(/^ZAP active scan/).check();
  await expect(active.locator("label.source", { hasText: "Web hygiene" })).toContainText("active · off by default");
  await expect(zap).toHaveCount(1);
  await expect(zap.getByRole("checkbox")).toBeChecked();
  await expect(active.getByRole("checkbox")).toHaveCount(count + 1);
  await expect(active.getByRole("checkbox", { checked: true })).toHaveCount(1);              // it brought no other stage with it

  await page.getByLabel(/^ZAP active scan/).uncheck();
  await expect(active.locator("label.source", { hasText: "Web hygiene" })).toHaveCount(0);
});

test("a stage re-run that turns out to be active still asks, after its second click", async ({ page }) => {
  const sent = await needsConfirm(page, `**/api/scans/${LATEST}/stages/tls/retry*`);
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await page.getByText(/^\d+ stages finished, no gaps reported$/).click();
  const tls = page.locator(".stage-row", { hasText: "TLS and certificates" });
  await tls.getByRole("button", { name: "Re-run", exact: true }).click();
  expect(sent).toEqual([]);
  await tls.getByRole("button", { name: "Click again: re-run this stage" }).click();
  const ask = card(page, "This will send active traffic");
  await expect(ask).toContainText(NEEDS_CONFIRM);
  expect(sent).toEqual([""]);                                                                 // nothing confirmed yet
  await ask.getByRole("button", { name: "Confirm and start" }).click();
  await expect.poll(() => sent).toEqual(["", "?confirm=active"]);
});

test("a finished stage with gaps is listed above the fold, and the card says finished can still be partial", async ({ page }) => {
  await stagesAs(page, { status: "completed" }, {
    new_certs: { status: "done", summary: { domains: 5, checked: 2, certificates: 9, last_90_days: 1, not_listed: 0, not_checked: 3 } },
    bbot_light: { summary: { live_hosts: 8, modules_dropped: ["robots"] } },
    ports: { summary: { ips_checked: 9, no_key: ["Censys"], over_limit: ["2 of 7 public IPs in the Censys lookup"] } },
    webfiles: { summary: { hosts: 8, files_not_checked: 0 } },
  });
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  await expect(page.locator("section.card").first()).toContainText("A finished stage can still have partial results");
  await expect(page.locator("section.card").first()).toContainText("4 of them with gaps, and none failed.");
  const group = page.locator(".stage-group", { hasText: "Finished, but with gaps (4)" });   // the fourth is the sample scan's own: no breach-data key
  await expect(group.locator(".stage-row", { hasText: "New certificates" })).toContainText("not checked: 3");
  await expect(group.locator(".stage-row", { hasText: "Live hosts" })).toContainText("BBOT modules that didn't load: robots");
  await expect(group.locator(".stage-row", { hasText: "Exposed services" })).toContainText("left out: 2 of 7 public IPs in the Censys lookup · no key: Censys");
  await expect(group.locator(".stage-row", { hasText: "web files" })).toHaveCount(0);          // a count of 0 is no gap
});

test("gaps next to a failure read as one sentence, and lookups that gave no answer count as gaps", async ({ page }) => {
  await stagesAs(page, { status: "completed" }, {
    new_certs: { status: "done", summary: { domains: 5, checked: 5, not_listed: 4, not_checked: 0 } },
    service_auth: { status: "done", summary: { checked: 3, unauthenticated: 0, auth_required: 1, unknown: 2 } },
    hibp: { status: "done", summary: { domains: 1, sources: ["XposedOrNot"] } },
    webfiles: { status: "failed", summary: {}, error: "timed out" },
  });
  await page.goto(`/scans/${LATEST}`);
  await openRunStep(page);
  const text = page.locator("section.card").first();
  await expect(text).toContainText("3 of them with gaps.");
  const group = page.locator(".stage-group", { hasText: "Finished, but with gaps (3)" });
  await expect(group).toContainText("not listed: 4");
  await expect(group).toContainText("couldn't tell whether a login is needed: 2");
  await expect(group).toContainText("no key: XposedOrNot domain key or HIBP");
});

test("setup marks the steps that lead to traffic, and Scope says what being in scope means", async ({ page }) => {
  await page.goto("/scans/new");
  const step = (name: string) => page.locator(".stepper li", { hasText: name });
  await expect(step("Authorisation")).toContainText("you confirm here");
  await expect(step("Run")).toContainText("sends traffic");
  await expect(page.locator(".stepper .tag")).toHaveCount(2);
  await showAs(page, "awaiting_scope");
  await page.goto(`/scans/${LATEST}`);
  await expect(page.getByText("In scope means the scan may send ordinary requests to it, and active tests, only if you turn them on and confirm them.")).toBeVisible();
  await expect(page.locator(".stepper .tag")).toHaveCount(2);
});
