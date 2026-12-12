// Mutation testing for the pure display logic (weekly, advisory: .github/workflows/mutation.yml).
// `npm run mutation`; the HTML report lands in reports/mutation/. A surviving mutant is a change no test noticed.
/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: "vitest",
  vitest: { configFile: "vitest.config.mjs" },
  mutate: ["src/transforms.ts", "src/tableSort.ts"],
  reporters: ["clear-text", "progress", "html", "json"],
  coverageAnalysis: "perTest",
  tempDirName: ".stryker-tmp",
  thresholds: { high: 80, low: 60, break: null },   // advisory: reports, never fails the run
};
