import { defineConfig, devices } from "@playwright/test";

// Browser tests against the real app: e2e/server.mjs seeds a synthetic acme.com database and serves the built
// frontend (run `node build.mjs` first; `npm run e2e` does both). Tests share one database, so they run serially.
const port = process.env.ASM_E2E_PORT || "8490";

export default defineConfig({
  testDir: "e2e",
  testMatch: /.*\.e2e\.ts$/,   // not *.test.ts / *.spec.ts, so vitest never picks these up
  outputDir: "e2e/.tmp/results",
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? [["list"], ["html", { outputFolder: "e2e/.tmp/report", open: "never" }]] : "list",
  use: {
    baseURL: `http://localhost:${port}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    { name: "setup", testMatch: /auth\.setup\.e2e\.ts$/ },
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.tmp/state.json" },
      dependencies: ["setup"],
      testIgnore: [/auth\.setup\.e2e\.ts$/, /visual\.e2e\.ts$/],
    },
    {
      // pixel baselines: only through e2e/visual.sh, inside the pinned Playwright image
      name: "visual",
      testMatch: /visual\.e2e\.ts$/,
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.tmp/state.json" },
      dependencies: ["setup"],
    },
  ],
  webServer: [
    {
      command: "node e2e/server.mjs",
      url: `http://127.0.0.1:${port}/api/health`,
      reuseExistingServer: false,
      timeout: 120_000,
      stdout: "pipe",
      stderr: "pipe",
    },
    {
      // the static public demo (#185): built from this checkout, served with no backend behind it
      command: "node e2e/demo-server.mjs",
      url: `http://127.0.0.1:${process.env.ASM_E2E_DEMO_PORT || "8491"}/index.html`,
      reuseExistingServer: false,
      timeout: 120_000,
      stdout: "pipe",
      stderr: "pipe",
    },
  ],
});
