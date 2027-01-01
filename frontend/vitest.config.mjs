// Vitest covers the data layer only (the UI is covered by the Playwright suite in e2e/).
// Coverage floors sit at the measured level when they were introduced (2026-12-12); raise them as tests grow, never lower.
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/transforms.ts", "src/briefing.ts", "src/handover.ts", "src/tableSort.ts", "src/scanData.ts", "src/demoAdapter.ts", "src/workQueue.ts", "src/queueView.ts", "src/decision.ts"],
      reporter: ["text-summary", "text"],
      thresholds: { statements: 83, branches: 75, functions: 80, lines: 86, "src/workQueue.ts": { 100: true } },
    },
  },
});
