import { expect, test as setup } from "@playwright/test";
import { accessToken, signIn } from "./helpers";

// Sign in once through the real login form; the other tests reuse this session (HttpOnly cookie + CSRF).
setup("sign in", async ({ page }) => {
  await signIn(page, accessToken());
  await expect(page.getByLabel("Access token")).toHaveCount(0);
  await page.evaluate(() => localStorage.setItem("asm-theme-prefs", JSON.stringify({ layout: "original", color: "classic", rail: "hover", work: false })));   // #177, #181: the suite runs on Classic in the Original shell; designs.e2e.ts and a11y.e2e.ts pick their own
  await page.context().storageState({ path: "e2e/.tmp/state.json" });
});
