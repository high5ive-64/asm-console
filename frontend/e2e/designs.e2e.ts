import { expect, test } from "@playwright/test";

// #177: the design picker. Amber is the default; Classic is the original light/dark/auto theme. The suite's saved
// session is pinned to Classic (auth.setup), so these tests clear or set the choice themselves.
const html = (page: import("@playwright/test").Page) => page.locator("html");
const fresh = async (page: import("@playwright/test").Page) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem("seen")) { sessionStorage.setItem("seen", "1"); localStorage.removeItem("asm-design"); } });
  await page.goto("/");
};

test("with nothing saved the app is Amber, dark-only (#177)", async ({ page }) => {
  await fresh(page);
  await expect(html(page)).toHaveAttribute("data-design", "amber");
  await expect(page.getByRole("radio", { name: "Amber" })).toBeChecked();
  await expect(page.getByRole("button", { name: /^Theme/ })).toBeDisabled();
});

test("picking a design applies it, and Classic brings the theme button back; both survive a reload (#177)", async ({ page }) => {
  await fresh(page);
  await page.getByRole("radio", { name: "Violet" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  await expect(page.getByRole("radio", { name: "Violet" })).toBeChecked();
  expect(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme)).toBe("dark");

  await page.reload();
  await expect(html(page)).toHaveAttribute("data-design", "violet");

  await page.getByRole("radio", { name: "Classic" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "classic");
  await expect(page.getByRole("button", { name: /^Theme/ })).toBeEnabled();
  await page.reload();
  await expect(page.getByRole("radio", { name: "Classic" })).toBeChecked();
});

test("an unknown saved design falls back to Amber (#177)", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("asm-design", "neon"));
  await page.goto("/");
  await expect(html(page)).toHaveAttribute("data-design", "amber");
});

test("arrow keys move between the designs (#177)", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("radio", { name: "Classic" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(html(page)).toHaveAttribute("data-design", "emerald");
  await page.keyboard.press("ArrowLeft");
  await expect(html(page)).toHaveAttribute("data-design", "classic");
});

for (const design of ["emerald", "violet", "amber"]) {
  test(`${design}: navigation, scan list, search and sign-out all stay reachable (#177)`, async ({ page }) => {
    await page.addInitScript((d) => localStorage.setItem("asm-design", d), design);
    await page.goto("/");
    for (const name of ["Home", "New scan", "Settings", "About", "Demo"]) await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
    await expect(page.getByText("Targets", { exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: /Dec 4/ }).first()).toBeVisible();
    await expect(page.getByRole("button", { name: /Search/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
    await page.getByRole("link", { name: "Demo", exact: true }).click();
    await expect(page.getByRole("heading", { name: "acme.com" })).toBeVisible();
  });

  test(`${design}: nothing sits on top of the navigation links, at 1280 and 1000 wide (#177)`, async ({ page }) => {
    await page.addInitScript((d) => localStorage.setItem("asm-design", d), design);
    for (const width of [1280, 1000]) {
      await page.setViewportSize({ width, height: 720 });
      await page.goto("/");
      await expect(page.getByRole("link", { name: "Demo", exact: true })).toBeVisible();
      const covered = await page.evaluate(() => [...document.querySelectorAll("nav.sidebar a.nav-link")].filter((a) => {
        const r = a.getBoundingClientRect();
        const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
        return !hit || !a.contains(hit);
      }).map((a) => a.textContent));
      expect(covered, `covered at ${width}px`).toEqual([]);
    }
  });
}
