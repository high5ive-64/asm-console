import { expect, test as setup } from "@playwright/test";
import { accessToken, signIn } from "./helpers";

// Sign in once through the real login form; the other tests reuse this session (HttpOnly cookie + CSRF).
setup("sign in", async ({ page }) => {
  await signIn(page, accessToken());
  await expect(page.getByLabel("Access token")).toHaveCount(0);
  await page.context().storageState({ path: "e2e/.tmp/state.json" });
});
