import { expect, test } from "@playwright/test";
import { card, configureServiceNow, startFakeServiceNow } from "./helpers";

// #32: open a ServiceNow incident from the Triage tab, against the local fake Table API
// (backend/tests/fake_servicenow.py on 127.0.0.1). Never a real instance. Uses scan 3 so the
// seeded tickets on the latest scan, which tickets.e2e.ts reads, are left alone.
const SCAN = "acme000000000003";
const HOST = "agent.acme.com";
let fakeUrl = "";
let stop = () => {};

test.beforeAll(async () => { ({ url: fakeUrl, stop } = await startFakeServiceNow()); });
test.afterAll(() => stop());

test("a ServiceNow incident is previewed, edited and opened from Triage; comments and closing sync back", async ({ page }) => {
  await page.clock.install();   // real time keeps flowing; lets the test jump to the next ticket poll
  await configureServiceNow(page, fakeUrl, "s3cret");

  await page.goto(`/scans/${SCAN}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  await page.getByLabel(`Asset status for ${HOST}`).selectOption("investigating");
  const row = page.locator("tr", { has: page.getByLabel(`Asset status for ${HOST}`) });
  await row.getByRole("button", { name: "+ Create ticket" }).click();

  // #169: the panel previews the ticket in three sections; the operator edits one and adds a note and a link
  const panel = page.getByRole("dialog", { name: `New ticket · ${HOST}` });
  for (const name of ["Description", "Triage", "Remediation"]) await expect(panel.getByRole("region", { name })).toBeVisible();
  await expect(panel.getByRole("region", { name: "Remediation" })).toContainText("Verify");
  const triage = panel.getByRole("region", { name: "Triage" });
  await triage.getByRole("button", { name: "Edit" }).click();
  const md = triage.getByLabel("Triage (Markdown)");
  await md.fill(`${await md.inputValue()}\n\nConfirmed with the app team on the call.`);
  await expect(triage.getByText("edited", { exact: true })).toBeVisible();
  await panel.getByLabel("Notes (added to the ticket)").fill("Raised from the e2e run.");
  await panel.getByRole("button", { name: "+ Add link" }).click();
  await panel.getByLabel("Link 1 label").fill("Runbook");
  await panel.getByLabel("Link 1 address").fill("https://wiki.example.com/runbook");
  await panel.screenshot({ path: "e2e/screenshots/ticket-panel-new.png" });
  await panel.getByRole("button", { name: "Create ticket in ServiceNow" }).dblclick();   // #116: a double click opens one incident

  const linked = page.getByRole("dialog", { name: `Ticket · ${HOST}` });   // the panel turns into the linked ticket's view
  await expect(linked.getByRole("link", { name: "INC0010001" })).toBeVisible();
  const auth = { Authorization: `Basic ${Buffer.from("asm-integration:s3cret").toString("base64")}` };
  const incident = async () => (await (await page.request.get(
    `${fakeUrl}/api/now/table/incident?sysparm_query=number=INC0010001&sysparm_fields=short_description,description,journal,state,close_notes`,
    { headers: auth })).json()).result[0];
  const inc = await incident();
  expect(inc.short_description).toContain(HOST);
  const full = inc.journal.length ? inc.journal[0] : inc.description;   // past 4,000 characters the whole text is the first work note
  expect(full).toContain("Confirmed with the app team on the call.");   // exactly what was shown, edits included
  expect(full).toContain("Raised from the e2e run.");
  expect(full).toContain("Runbook (https://wiki.example.com/runbook)");
  expect((await page.request.get(`${fakeUrl}/api/now/table/incident?sysparm_query=number=INC0010002&sysparm_fields=number`, { headers: auth }).then((r) => r.json())).result).toEqual([]);

  // a comment is a work note; the description isn't rewritten
  await linked.getByLabel("Comment", { exact: true }).fill("Patch window booked for Friday.");
  await linked.getByRole("button", { name: "Post comment" }).click();
  await expect(page.getByText("Comment added to INC0010001")).toBeVisible();
  const after = await incident();
  expect(after.journal.at(-1)).toContain("Patch window booked for Friday.");
  expect(after.description).toBe(inc.description);

  await linked.getByRole("button", { name: "Close", exact: true }).click();
  const ticket = row.locator(".wf-ticket-val");
  await expect(ticket.getByRole("link", { name: "INC0010001" })).toBeVisible();
  await expect(row.getByRole("button", { name: /Create ticket|Creating/ })).toHaveCount(0);   // linked: no second create
  await expect(page.getByText(/already (has a ticket|being created)/)).toHaveCount(0);
  await expect(ticket).toContainText("open");
  await row.screenshot({ path: "e2e/screenshots/servicenow-ticket-open.png" });

  const issues = row.locator("td > span.tag-warn");   // the row's open-issue count (the ticket badge sits deeper)
  await expect(issues).toHaveText(/^\d+$/);

  // closed from the console: ServiceNow resolves the incident (state 6) and the host's findings are resolved here
  await row.getByRole("button", { name: "Manage ticket" }).click();
  await linked.getByLabel("Note with the change (optional)").fill("Fixed and re-scanned.");
  await linked.getByRole("button", { name: "Close ticket" }).click();
  await expect(page.getByText(new RegExp(`INC0010001 closed: \\d+ findings? on ${HOST.replace(/\./g, "\\.")} marked resolved`))).toBeVisible();
  const closed = await incident();
  expect(closed.state).toBe("6");
  expect(closed.close_notes).toContain("Fixed and re-scanned.");   // a resolving note goes into the close notes
  await linked.getByRole("button", { name: "Close", exact: true }).click();
  await ticket.getByRole("button", { name: "↻" }).click();
  await expect(ticket).toContainText("closed");
  await expect(issues).toHaveCount(0);                    // the row's count refreshes without a reload
  await row.screenshot({ path: "e2e/screenshots/servicenow-ticket-closed.png" });

  // reopened in ServiceNow, no click: an open Triage tab re-polls linked tickets every minute (#87, interim)
  await page.request.post(`${fakeUrl}/_fake/state`, { data: { number: "INC0010001", state: "2" } });
  await page.clock.fastForward(60_000);
  await expect(ticket).toContainText("open");
  await expect(page.getByText(new RegExp(`Ticket reopened: \\d+ findings? on ${HOST.replace(/\./g, "\\.")}`))).toBeVisible();
  await expect(issues).toHaveText(/^\d+$/);

  // tidy up: other specs don't expect ServiceNow credentials
  await page.goto("/settings");
  await card(page, "ServiceNow").getByRole("button", { name: "Remove" }).click();
  await card(page, "ServiceNow").getByRole("button", { name: /Click again: remove the/ }).click();   // two clicks (#110)
  await expect(card(page, "ServiceNow").getByText("not set", { exact: true })).toBeVisible();
});

// #36: a read-only CMDB sync fills empty Triage owner / team on the latest scan; an analyst's entry is kept
test("a ServiceNow CMDB sync fills empty owner and team in Triage, and keeps what's already set", async ({ page }) => {
  await configureServiceNow(page, fakeUrl, "s3cret");
  await page.request.post(`${fakeUrl}/_fake/cmdb`, { data: { records: [
    { fqdn: "mail.acme.com", owned_by: "Mo Rahman", support_group: "Messaging" },           // empty in Triage: filled
    { fqdn: "billing.acme.com", owned_by: "Someone Else", support_group: "Other team" },    // set by an analyst: kept
  ] } });

  await page.goto("/settings");
  await page.getByRole("tab", { name: "CMDB" }).click();
  const sync = card(page, "Sync from ServiceNow CMDB");
  await sync.getByRole("button", { name: "Sync now" }).click();
  await expect(page.getByText("Matched 2 of your hosts in 2 CMDB records. Filled owner, team or criticality on 1.")).toBeVisible();
  await sync.screenshot({ path: "e2e/screenshots/cmdb-sync.png" });

  await page.goto("/scans/acme000000000004");
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  const row = (host: string) => page.locator("tr", { has: page.getByText(host, { exact: true }) }).first();
  await expect(row("mail.acme.com").locator(".wf-known")).toHaveText("Mo Rahman · Messaging");
  await expect(row("billing.acme.com").locator(".wf-known")).toHaveText("Priya Shah · Payments Platform · Crown jewel");

  // tidy up: other specs don't expect ServiceNow credentials
  await page.goto("/settings");
  await card(page, "ServiceNow").getByRole("button", { name: "Remove" }).click();
  await card(page, "ServiceNow").getByRole("button", { name: /Click again: remove the/ }).click();
  await expect(card(page, "ServiceNow").getByText("not set", { exact: true })).toBeVisible();
});
