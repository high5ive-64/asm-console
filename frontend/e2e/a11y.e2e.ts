import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { LATEST, OLDEST } from "./helpers";

test.afterEach(({ page }) => page.unrouteAll({ behavior: "wait" }));   // a reply still being mocked must not outlive its test

// Accessibility: axe-core (WCAG 2.1 A/AA) on every screen, light and dark. Fails on a serious or critical
// violation unless it is in KNOWN below, and fails when a KNOWN entry stops occurring, so the list only shrinks.
const TABS = ["overview", "ai", "changes", "assets", "ips", "risk", "paths", "findings", "dashboard", "triage", "files", "reports"];

// #214: a finding's page, Triage tab: the lifecycle rail and the per-host table
const openFindingWork = async (p: Page) => {
  await p.goto(`/scans/${LATEST}?tab=overview`);
  await p.locator(".wl-row", { has: p.locator(".step-pill", { hasText: "Waiting" }) }).first().click();
  await p.getByRole("dialog", { name: "Detail" }).getByRole("button", { name: /View full detail/ }).click();
  await p.getByRole("tab", { name: "Triage" }).click();
  await expect(p.locator(".work-table")).toBeVisible();
};

const SCREENS: { name: string; open: (page: Page) => Promise<void> }[] = [
  { name: "home", open: async (p) => { await p.goto("/"); } },
  { name: "new-scan", open: async (p) => { await p.goto("/scans/new"); } },
  { name: "run", open: async (p) => {
    await p.goto(`/scans/${OLDEST}`);
    await p.getByRole("button", { name: /Scan setup/ }).click();
    await p.locator("button.step-btn", { hasText: "Run" }).click();
    await p.getByText(/^\d+ stages finished, no gaps reported$/).click();   // finished stages are folded; axe skips what is hidden
  } },
  { name: "scope", open: async (p) => {
    await p.goto(`/scans/${OLDEST}`);
    await p.getByRole("button", { name: /Scan setup/ }).click();
    await p.locator("button.step-btn", { hasText: "Scope" }).click();
    await expect(p.locator(".cand.root")).toBeVisible();
  } },
  { name: "settings", open: async (p) => { await p.goto("/settings"); await expect(p.getByRole("heading", { name: "ServiceNow", exact: true })).toBeVisible(); } },
  { name: "settings-appearance", open: async (p) => { await p.goto("/settings/appearance"); await expect(p.getByRole("heading", { name: "Layout", exact: true })).toBeVisible(); } },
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
  { name: "results-triage-by-fix", open: async (p) => {   // #217: the By fix lens with its first row open
    await p.addInitScript(() => localStorage.setItem("asm-work-lens", "fix"));
    await p.goto(`/scans/${LATEST}?tab=triage`);
    await p.getByTestId("fix-row").first().getByRole("button", { name: /^[▸▾]/ }).click();
  } },
  { name: "finding-work", open: openFindingWork },
  { name: "finding-work-suggested", open: async (p) => {   // #520: a suggestion that is also the current answer, with an action for you
    await p.route("**/triage/brief?*", async (route) => {   // changed in the response, so the shared database isn't written to
      const response = await route.fetch();
      const b = await response.json();
      const { owner, team } = b.suggestions.owners[0];
      await route.fulfill({ response, json: { ...b, triage: { ...b.triage, owner, team, criticality: null } } });
    });
    await openFindingWork(p);
    await expect(p.locator(".opt-on.opt-sug .tag")).toBeVisible();
    await expect(p.locator(".ar-first .tag")).toBeVisible();
  } },
  { name: "finding-detail", open: async (p) => {   // the finding's page, Detail tab: fix, steps, evidence, kill chains
    await p.goto(`/scans/${LATEST}?tab=overview`);
    await p.locator(".wl-row", { has: p.locator(".step-pill", { hasText: "Waiting" }) }).first().click();
    await p.getByRole("dialog", { name: "Detail" }).getByRole("button", { name: /View full detail/ }).click();
    await expect(p.locator(".finding-page .fpage-cols")).toBeVisible();
  } },
  { name: "results-risk-unfolded", open: async (p) => {
    await p.goto(`/scans/${LATEST}?tab=risk`);
    for (const s of await p.getByTestId("risk-dashboard").locator("details > summary").all()) await s.click();
  } },
  { name: "results-dns", open: async (p) => {   // #520: with a filter chip selected
    await p.goto(`/scans/${LATEST}?tab=dns`);
    await p.locator(".glance .chip").first().click();
    await expect(p.locator(".glance .chip.on")).toBeVisible();
    // axe can't measure text over a gradient, which Emerald and Violet cards have: put the plain panel colour behind it
    await p.locator("section.card").evaluateAll((els) => els.forEach((e) => { (e as HTMLElement).style.background = "var(--panel)"; }));
  } },
  ...TABS.map((t) => ({ name: `results-${t}`, open: async (p: Page) => { await p.goto(`/scans/${LATEST}?tab=${t}`); } })),
];

// `<screen>/<theme>/<axe rule id>`: violations accepted for now, each with the issue that tracks it.
const KNOWN: Record<string, string> = {};

// #177, #181, #201: the three alternative designs are dark by default and light when the light / dark button says so (pinned here
// through asm-theme, as the button does); each is checked on the screens that exercise every shared component,
// in the Original shell and in the new layouts (the Settings → Appearance page is new).
const DESIGN_SCREENS = ["home", "new-scan", "run", "settings", "ticket-panel", "results-overview", "results-risk", "results-risk-unfolded", "results-paths", "results-assets", "results-dns", "results-findings", "results-dashboard", "results-triage", "results-triage-by-fix", "finding-work", "finding-work-suggested"];
const LAYOUT_SCREENS = ["home", "settings", "settings-appearance", "results-overview", "results-risk", "results-findings"];
type Mode = { theme: string; scheme: "light" | "dark"; layout: string; design: string; screens: typeof SCREENS; pin?: boolean };
const pick = (names: string[]) => names.map((n) => {
  const s = SCREENS.find((x) => x.name === n);
  if (!s) throw new Error(`a11y: no screen named "${n}"`);   // a typo must not drop a screen silently
  return s;
});
const MODES: Mode[] = [
  { theme: "light", scheme: "light", layout: "original", design: "classic", screens: SCREENS },
  { theme: "dark", scheme: "dark", layout: "original", design: "classic", screens: SCREENS },
  ...["emerald", "violet", "amber"].map((d) => ({ theme: d, scheme: "dark" as const, layout: "original", design: d, screens: pick(DESIGN_SCREENS) })),
  { theme: "rail-light", scheme: "light", layout: "rail", design: "classic", screens: pick(LAYOUT_SCREENS) },
  { theme: "rail-dark", scheme: "dark", layout: "rail", design: "classic", screens: pick(LAYOUT_SCREENS) },
  { theme: "rail-amber", scheme: "dark", layout: "rail", design: "amber", screens: pick(LAYOUT_SCREENS) },
  { theme: "rail-emerald", scheme: "dark", layout: "rail", design: "emerald", screens: pick(LAYOUT_SCREENS) },
  { theme: "sidebar-violet", scheme: "dark", layout: "sidebar", design: "violet", screens: pick(LAYOUT_SCREENS) },
  { theme: "chapters-amber", scheme: "dark", layout: "chapters", design: "amber", screens: pick(LAYOUT_SCREENS) },
  ...["emerald", "violet", "amber"].flatMap((d) => [
    { theme: `${d}-light`, scheme: "light" as const, layout: "original", design: d, screens: pick(DESIGN_SCREENS), pin: true },
    { theme: `rail-${d}-light`, scheme: "light" as const, layout: "rail", design: d, screens: pick(LAYOUT_SCREENS), pin: true },
  ]),
  { theme: "sidebar-violet-light", scheme: "light", layout: "sidebar", design: "violet", screens: pick(LAYOUT_SCREENS), pin: true },
  { theme: "chapters-emerald-light", scheme: "light", layout: "chapters", design: "emerald", screens: pick(LAYOUT_SCREENS), pin: true },
];

for (const { theme, scheme, layout, design, screens, pin } of MODES) {
  test.describe(`a11y ${theme}`, () => {
    test.use({ colorScheme: scheme });
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((j) => localStorage.setItem("asm-theme-prefs", j), JSON.stringify({ layout, color: design, rail: "hover", work: false }));
      if (pin) await page.addInitScript(() => localStorage.setItem("asm-theme", "light"));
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
