// Frontend architecture rules (npm run depcruise). A failure means a boundary moved: fix the import, or change
// the rule here on purpose with a reason.
/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-circular",
      severity: "error",
      comment: "Import cycles make load order fragile and hide which module owns what.",
      from: {},
      to: { circular: true },
    },
    {
      name: "components-dont-import-pages",
      severity: "error",
      comment: "components/ are shared building blocks; a page depends on them, never the other way round.",
      from: { path: "^src/components/" },
      to: { path: "^src/pages/" },
    },
    {
      name: "data-layer-has-no-ui",
      severity: "error",
      comment: "The data layer (api, demo adapter, cache, transforms, sorting, router) must not import React UI.",
      from: { path: "^src/(api|demoAdapter|scanData|transforms|tableSort|router|stages|riskWeights|keyValue|scheduleText|briefing)\\.ts$" },
      to: { path: "^src/(pages|components)/" },
    },
    {
      name: "pages-import-only-known-pages",
      severity: "error",
      comment:
        "Pages are mostly independent. Today's edges: Scan composes NewScan, Run and Results; Demo reuses Results; DemoSite (the static demo's shell) composes Demo. " +
        "A new edge usually means shared code that belongs in components/.",
      from: { path: "^src/pages/([^/]+)\\.tsx$", pathNot: "^src/pages/(Scan|Demo|DemoSite)\\.tsx$" },
      to: { path: "^src/pages/" , pathNot: "^src/pages/results/" },
    },
    {
      name: "results-tabs-dont-import-tabs",
      severity: "error",
      comment:
        "Each Results tab stands alone (#105). Code two tabs need goes in results/shared.tsx, or a panel " +
        "(EntityDrawer, SurfaceMap, AiCards, TicketPanel, HostWorkflow, DecisionPanel, ReadingPane) that tabs may use.",
      from: { path: "^src/pages/results/(Overview|Changes|Assets|Ips|Dns|AttackPaths|Findings|FindingPage|Triage|Files|Reports|Ai)\\.tsx$" },
      to: { path: "^src/pages/results/(Overview|Changes|Assets|Ips|Dns|AttackPaths|Findings|FindingPage|Triage|Files|Reports|Ai)\\.tsx$" },
    },
    {
      name: "results-panels-and-shared-stay-below-tabs",
      severity: "error",
      comment: "Panels and shared.tsx sit below the tabs and the Results shell; they never import upward.",
      from: { path: "^src/pages/results/(EntityDrawer|SurfaceMap|AiCards|TicketPanel|HostWorkflow|DecisionPanel|ReadingPane|shared)\\.tsx$" },
      to: { path: "^src/pages/(Results|results/(Overview|Changes|Assets|Ips|Dns|AttackPaths|Findings|FindingPage|Triage|Files|Reports|Ai))\\.tsx$" },
    },
    {
      name: "not-to-unresolvable",
      severity: "error",
      comment: "An import that resolves to nothing is a typo or a missing file.",
      from: {},
      to: { couldNotResolve: true },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    exclude: { path: "(^|/)(test|e2e)/|\\.test\\.ts$" },
    tsConfig: { fileName: "tsconfig.json" },
    tsPreCompilationDeps: true,
    enhancedResolveOptions: { extensions: [".ts", ".tsx", ".js", ".json"] },
  },
};
