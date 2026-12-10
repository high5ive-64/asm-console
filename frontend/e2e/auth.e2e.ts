import { expect, test } from "@playwright/test";
import { accessToken, signIn } from "./helpers";

test.describe("login", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a wrong token is refused and the form stays", async ({ page }) => {
    await signIn(page, "definitely-not-the-token");
    await expect(page.locator(".field-error")).toBeVisible();
    await expect(page.getByLabel("Access token")).toBeVisible();
  });

  test("the right token signs in to the scan list", async ({ page }) => {
    await signIn(page, accessToken());
    await expect(page.getByLabel("Access token")).toHaveCount(0);
    await expect(page.getByText("acme.com").first()).toBeVisible();
  });
});
