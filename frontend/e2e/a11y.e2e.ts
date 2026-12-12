import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

// Accessibility: axe-core (WCAG 2.1 A/AA) on every screen, light and dark. Fails on a serious or critical
// violation unless it is in KNOWN below, and fails when a KNOWN entry stops occurring, so the list only shrinks.
const TABS = ["overview", "ai", "changes", "assets", "ips", "dns", "paths", "findings", "triage", "files", "reports"];

const SCREENS: { name: string; open: (page: Page) => Promise<void> }[] = [
  { name: "home", open: async (p) => { await p.goto("/"); } },
  { name: "new-scan", open: async (p) => { await p.goto("/scans/new"); } },
  { name: "run", open: async (p) => {
    await p.goto(`/scans/${OLDEST}`);
    await p.getByRole("button", { name: /Scan setup/ }).click();
    await p.locator("button.step-btn", { hasText: "Run" }).click();
  } },
  { name: "settings", open: async (p) => { await p.goto("/settings"); await expect(p.getByRole("heading", { name: "ServiceNow", exact: true })).toBeVisible(); } },
  { name: "demo", open: async (p) => { await p.goto("/demo"); } },
  { name: "ticket-panel", open: async (p) => {   // #169: the new-ticket drawer, with one section in edit mode
    await p.goto("/scans/acme000000000003?tab=triage");   // scan 3: no other spec reads billing's Triage state there
    await p.getByLabel("Asset status for billing.acme.com").selectOption("investigating");
    await p.locator("tr", { has: p.getByLabel("Asset status for billing.acme.com") }).getByRole("button", { name: "+ Create ticket" }).click();
    const panel = p.getByRole("dialog", { name: /^New ticket/ });
    await expect(panel.getByRole("region", { name: "Remediation" })).toBeVisible();
    await panel.getByRole("region", { name: "Triage" }).getByRole("button", { name: "Edit" }).click();
    await panel.getByRole("button", { name: "+ Add link" }).click();
  } },
  ...TABS.map((t) => ({ name: `results-${t}`, open: async (p: Page) => { await p.goto(`/scans/${LATEST}?tab=${t}`); } })),
];

// `<screen>/<theme>/<axe rule id>`: violations accepted for now, each with the issue that tracks it.
const KNOWN: Record<string, string> = {};

// #177: the three alternative designs are dark-only; each is checked on the screens that exercise every shared component.
const DESIGN_SCREENS = ["home", "new-scan", "run", "settings", "ticket-panel", "results-overview", "results-assets", "results-findings", "results-triage"];
const MODES: { theme: string; scheme: "light" | "dark"; design: string; screens: typeof SCREENS }[] = [
  { theme: "light", scheme: "light", design: "classic", screens: SCREENS },
  { theme: "dark", scheme: "dark", design: "classic", screens: SCREENS },
  ...["emerald", "violet", "amber"].map((d) => ({ theme: d, scheme: "dark" as const, design: d, screens: SCREENS.filter((s) => DESIGN_SCREENS.includes(s.name)) })),
];

for (const { theme, scheme, design, screens } of MODES) {
  test.describe(`a11y ${theme}`, () => {
    test.use({ colorScheme: scheme });
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((d) => localStorage.setItem("asm-design", d), design);
    });
    for (const s of screens) {
      test(`axe: ${s.name}`, async ({ page }) => {
        await s.open(page);
        await page.waitForLoadState("networkidle");
        await expect(page.getByText("Loading…")).toHaveCount(0);
        const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
        const bad = violations.filter((v) => v.impact === "serious" || v.impact === "critical");
        const found = bad.map((v) => `${s.name}/${theme}/${v.id}`);
        const unexpected = bad
          .filter((v) => !(`${s.name}/${theme}/${v.id}` in KNOWN))
          .map((v) => `${v.id} (${v.impact}): ${v.help}\n  ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join("\n  ")}`);
        expect(unexpected, "new accessibility violations").toEqual([]);
        const fixed = Object.keys(KNOWN).filter((k) => k.startsWith(`${s.name}/${theme}/`) && !found.includes(k));
        expect(fixed, "fixed: remove these from KNOWN").toEqual([]);
      });
    }
  });
}
