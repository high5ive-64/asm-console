import { readFileSync } from "node:fs";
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
