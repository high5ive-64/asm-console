import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";

/** The access token e2e/server.mjs minted for this run. */
export const accessToken = (): string => readFileSync(new URL(".tmp/token", import.meta.url), "utf8").trim();

/** The seeded synthetic scans: 001 is the oldest (its approval is expired by server.mjs), 004 the latest. */
export const OLDEST = "acme000000000001";
export const LATEST = "acme000000000004";

/** A Card by its heading. */
export const card = (page: Page, title: string | RegExp): Locator =>
  page.locator("section.card", { has: page.getByRole("heading", { name: title, exact: typeof title === "string" }) });

export async function signIn(page: Page, token: string): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Access token").fill(token);
  await page.getByRole("button", { name: "Sign in" }).click();
}

/** Start backend/tests/fake_servicenow.py on 127.0.0.1 (never a real instance). Returns its URL and a stop(). */
export async function startFakeServiceNow(): Promise<{ url: string; stop: () => void }> {
  const fake = spawn(process.env.ASM_E2E_PYTHON || "python3", [fileURLToPath(new URL("../../backend/tests/fake_servicenow.py", import.meta.url)), "0"], { stdio: ["ignore", "pipe", "inherit"] });
  const port = await new Promise<string>((resolve, reject) => {
    fake.stdout!.on("data", (b: Buffer) => { const m = /ready (\d+)/.exec(b.toString()); if (m) resolve(m[1]); });
    fake.on("exit", (code) => reject(new Error(`fake ServiceNow exited (${code})`)));
  });
  return { url: `http://127.0.0.1:${port}`, stop: () => fake.kill() };
}

/** Fill the ServiceNow card in Settings → Sources & keys and save it (#93: one card, one Save). */
export async function configureServiceNow(page: Page, url: string, password: string): Promise<Locator> {
  await page.goto("/settings");
  const c = card(page, "ServiceNow");
  await c.getByLabel("ServiceNow instance URL").fill(url);
  await c.getByLabel("ServiceNow user").fill("asm-integration");
  await c.getByLabel("ServiceNow password").fill(password);
  await c.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("ServiceNow settings saved")).toBeVisible();   // the save finished, not an earlier run's badge
  await expect(c.getByText("configured", { exact: true })).toBeVisible();
  return c;
}
