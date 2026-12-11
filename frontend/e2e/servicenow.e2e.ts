import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { card } from "./helpers";

// #32: open a ServiceNow incident from the Triage tab, against the local fake Table API
// (backend/tests/fake_servicenow.py on 127.0.0.1). Never a real instance. Uses scan 3 so the
// seeded tickets on the latest scan, which tickets.e2e.ts reads, are left alone.
const SCAN = "acme000000000003";
const HOST = "agent.acme.com";
const FAKE = fileURLToPath(new URL("../../backend/tests/fake_servicenow.py", import.meta.url));

let fake: ChildProcess;
let fakeUrl = "";

test.beforeAll(async () => {
  fake = spawn(process.env.ASM_E2E_PYTHON || "python3", [FAKE, "0"], { stdio: ["ignore", "pipe", "inherit"] });
  const port = await new Promise<string>((resolve, reject) => {
    fake.stdout!.on("data", (b: Buffer) => { const m = /ready (\d+)/.exec(b.toString()); if (m) resolve(m[1]); });
    fake.on("exit", (code) => reject(new Error(`fake ServiceNow exited (${code})`)));
  });
  fakeUrl = `http://127.0.0.1:${port}`;
});

test.afterAll(() => { fake?.kill(); });

async function setKey(page: Page, label: string, value: string) {
  const c = card(page, label);
  await c.getByLabel(`${label} key`).fill(value);
  await c.getByRole("button", { name: "Save" }).click();
  await expect(c.getByText("set", { exact: true })).toBeVisible();
}

test("a ServiceNow incident is opened from Triage, and closing it resolves the host's findings", async ({ page }) => {
  await page.clock.install();   // real time keeps flowing; lets the test jump to the next ticket poll
  await page.goto("/settings");
  await setKey(page, "ServiceNow instance URL", fakeUrl);
  await setKey(page, "ServiceNow user", "asm-integration");
  await setKey(page, "ServiceNow password", "s3cret");

  await page.goto(`/scans/${SCAN}`);
  await page.locator("nav button.section", { hasText: "Work" }).click();
  await page.getByRole("tab", { name: "Triage" }).click();
  await page.getByLabel(`Asset status for ${HOST}`).selectOption("investigating");
  const row = page.locator("tr", { has: page.getByLabel(`Asset status for ${HOST}`) });
  await row.getByRole("button", { name: "+ Create ticket" }).dblclick();   // #116: a double click opens one incident

  const ticket = row.locator(".wf-ticket-val");
  await expect(ticket.getByRole("link", { name: "INC0010001" })).toBeVisible();
  await expect(row.getByRole("button", { name: /Create ticket|Creating/ })).toHaveCount(0);   // linked: no second create
  await expect(page.getByText(/already (has a ticket|being created)/)).toHaveCount(0);
  await expect(ticket).toContainText("open");
  await row.screenshot({ path: "e2e/screenshots/servicenow-ticket-open.png" });

  const issues = row.locator("td > span.badge-warn");   // the row's open-issue count (the ticket badge sits deeper)
  await expect(issues).toHaveText(/^\d+$/);

  // the incident is resolved in ServiceNow (state 6); the next poll resolves the host's findings
  await page.request.post(`${fakeUrl}/_fake/state`, { data: { number: "INC0010001", state: "6" } });
  await ticket.getByRole("button", { name: "↻" }).click();
  await expect(ticket).toContainText("closed");
  await expect(page.getByText(new RegExp(`Ticket closed: \\d+ findings? on ${HOST.replace(/\./g, "\\.")} marked resolved`))).toBeVisible();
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
  for (const label of ["ServiceNow instance URL", "ServiceNow user", "ServiceNow password"]) {
    await card(page, label).getByRole("button", { name: "Remove" }).click();
    await expect(card(page, label).getByText("not set")).toBeVisible();
  }
});
