import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

// #182: install themes from pasted text, a file or an https address; validate every one; fall back to Amber.
// The suite's saved session is Classic + Original (auth.setup); each test starts with no installed themes.
const theme = (over: Record<string, unknown> = {}, tokens: Record<string, string> = {}) => JSON.stringify({
  format: 1, id: "midnight", label: "Midnight", blurb: "Deep blue", author: "Sam", version: "1.0.0", scheme: "dark", base: "violet",
  tokens: { "--bg": "#0b0d14", "--panel": "#171a24", "--panel-2": "#1d2130", "--text": "#eceef6", "--muted": "#9ba1b6", "--border": "#262a3a", "--accent": "#00c2a8", "--accent-ink": "#04140a", ...tokens },
  ...over,
});
const html = (page: Page) => page.locator("html");
const accent = (page: Page) => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim());

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem("seen")) { sessionStorage.setItem("seen", "1"); localStorage.removeItem("asm-themes"); } });
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Appearance" }).click();
});

const paste = async (page: Page, json: string) => {
  await page.getByLabel("Paste a theme").fill(json);
  await page.getByRole("button", { name: "Review pasted theme" }).click();
};

test("a pasted theme is reviewed, installed, used, remembered and removed (#182)", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await paste(page, theme());
  const review = page.getByRole("group", { name: "Review before installing" });
  await expect(review).toContainText("Midnight");
  await expect(review).toContainText("by Sam");
  await review.getByRole("button", { name: "Install" }).click();
  await expect(page.getByRole("main").getByRole("status")).toContainText("Midnight 1.0.0 installed");
  await page.getByRole("button", { name: "Use Midnight" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "violet");        // its base skin
  expect(await accent(page)).toBe("#00c2a8");                                // its own token, set through the style API under the strict CSP
  await expect(page.locator(".thm-use")).toHaveText("In use");
  await expect(page.getByRole("main").getByRole("radio", { name: "Violet" })).toHaveAttribute("aria-checked", "false");   // no built-in colour is the chosen one
  await page.reload();
  await expect(html(page)).toHaveAttribute("data-design", "violet");
  expect(await accent(page)).toBe("#00c2a8");
  await page.getByRole("tab", { name: "Appearance" }).click();
  await page.getByRole("button", { name: "Remove Midnight" }).click();
  await expect(page.getByText("None installed")).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-design", "amber");          // the safe fallback
  expect(await accent(page)).not.toBe("#00c2a8");
  expect(errors.filter((e) => /Content Security Policy/i.test(e))).toEqual([]);
});

test("choosing a built-in colour leaves an installed theme (#182)", async ({ page }) => {
  await paste(page, theme());
  await page.getByRole("button", { name: "Install" }).click();
  await page.getByRole("button", { name: "Use Midnight" }).click();
  await page.getByRole("main").getByRole("radio", { name: "Emerald" }).click();
  await expect(html(page)).toHaveAttribute("data-design", "emerald");
  expect(await accent(page)).not.toBe("#00c2a8");
  await expect(page.getByRole("button", { name: "Use Midnight" })).toBeVisible();
});

for (const [why, json, msg] of [
  ["a colour that fetches a remote image", theme({}, { "--accent": "url(https://evil.example/x.png)" }), "--accent must be a #hex, rgb() or hsl() colour"],
  ["a token a theme may not set", theme({}, { "background-image": "#fff" }), 'token "background-image" is not one a theme may set'],
  ["a field that isn't part of the format", theme({ script: "alert(1)" }), 'unknown field "script"'],
  ["text that is too hard to read", theme({}, { "--text": "#101420" }), "too hard to read"],
  ["the id of a built-in colour", theme({ id: "amber" }), "taken by a built-in"],
  ["markup in the name", theme({ label: "<img src=x onerror=alert(1)>" }), "label must be"],
  ["text that isn't JSON", "{not json", "isn't valid JSON"],
] as const) {
  test(`refuses ${why} (#182)`, async ({ page }) => {
    await paste(page, json);
    await expect(page.getByRole("alert")).toContainText(msg);
    await expect(page.getByRole("group", { name: "Review before installing" })).toHaveCount(0);
    await expect(page.getByText("None installed")).toBeVisible();
    expect(await accent(page)).not.toBe("url(https://evil.example/x.png)");
  });
}

test("a theme file can be chosen, and an oversized one is refused (#182)", async ({ page }) => {
  await page.locator('.thm-file input[type="file"]').setInputFiles({ name: "t.json", mimeType: "application/json", buffer: Buffer.from(theme({ id: "from-file", label: "From file" })) });
  await expect(page.getByRole("group", { name: "Review before installing" })).toContainText("From file");
  await page.locator('.thm-file input[type="file"]').setInputFiles({ name: "big.json", mimeType: "application/json", buffer: Buffer.alloc(70 * 1024, "x") });
  await expect(page.getByRole("alert")).toContainText("larger than 64 KB");
});

test("a theme from an address is fetched by the server, reviewed, installed and checked for updates (#182)", async ({ page }) => {
  let served = theme({ id: "remote", label: "Remote" });
  await page.route("**/api/themes/fetch", (r) => r.fulfill({ json: { theme: JSON.parse(served) } }));
  await page.getByLabel("Or an https address").fill("https://themes.example/remote.json");
  await page.getByRole("button", { name: "Fetch" }).click();
  await expect(page.getByRole("group", { name: "Review before installing" })).toContainText("themes.example");
  await page.getByRole("button", { name: "Install" }).click();
  await expect(page.getByRole("listitem").filter({ hasText: "Remote" })).toContainText("themes.example");
  await page.getByRole("button", { name: "Check Remote for an update" }).click();
  await expect(page.getByRole("main").getByRole("status")).toContainText("Remote 1.0.0 is up to date");
  served = theme({ id: "remote", label: "Remote", version: "1.1.0" });
  await page.getByRole("button", { name: "Check Remote for an update" }).click();
  await expect(page.getByRole("main").getByRole("status")).toContainText("Remote updated to 1.1.0");
  served = theme({ id: "other", label: "Other", version: "9.0.0" });                       // a different theme at the same address
  await page.getByRole("button", { name: "Check Remote for an update" }).click();
  await expect(page.getByRole("alert")).toContainText("a different theme");
});

test("an address the server refuses shows why (#182)", async ({ page }) => {
  await page.route("**/api/themes/fetch", (r) => r.fulfill({ status: 422, json: { error: "that address doesn't resolve to a public host" } }));
  await page.getByLabel("Or an https address").fill("https://internal.example/t.json");
  await page.getByRole("button", { name: "Fetch" }).click();
  await expect(page.getByRole("alert")).toContainText("public host");
});

test("a theme that names a layout opens it, and a light theme sets a light scheme (#182)", async ({ page }) => {
  await paste(page, theme({ id: "daylight", label: "Daylight", scheme: "light", base: "classic", layout: "sidebar" },
    { "--bg": "#ffffff", "--panel": "#f3f5f9", "--panel-2": "#eef1f6", "--text": "#141924", "--muted": "#5b6478", "--border": "#d5dae4", "--accent": "#2f5bea", "--accent-ink": "#ffffff" }));
  await page.getByRole("button", { name: "Install" }).click();
  await page.getByRole("button", { name: "Use Daylight" }).click();
  await expect(html(page)).toHaveAttribute("data-layout", "sidebar");
  expect(await page.evaluate(() => document.documentElement.style.colorScheme)).toBe("light");
});

test("the install form, the review, the error and the installed list pass axe, with a theme in use (#182)", async ({ page }) => {
  const axe = async () => (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0]?.target}`);
  await paste(page, theme({}, { "--accent": "url(x)" }));
  await expect(page.getByRole("alert")).toBeVisible();
  expect(await axe()).toEqual([]);
  await paste(page, theme());
  await expect(page.getByRole("group", { name: "Review before installing" })).toBeVisible();
  expect(await axe()).toEqual([]);
  await page.getByRole("button", { name: "Install" }).click();
  await page.getByRole("button", { name: "Use Midnight" }).click();
  await page.waitForFunction(() => document.getAnimations().length === 0);   // axe reads colours, so let the theme change finish transitioning
  expect(await axe()).toEqual([]);
});
