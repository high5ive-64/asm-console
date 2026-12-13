import { beforeEach, describe, expect, it, vi } from "vitest";
import { shiftDates } from "../demoAdapter";

// The static demo keeps its routes in the hash and the open view in the query string (#185). The router and viewState read
// window.location, so stub just enough of it, before they are imported.
const loc = { pathname: "/asm-console/", search: "", hash: "" };
const pushed: string[] = [];
beforeEach(() => {
  loc.pathname = "/asm-console/"; loc.search = ""; loc.hash = ""; pushed.length = 0;
  vi.stubGlobal("window", {
    location: loc,
    history: { pushState: (_: unknown, __: string, url: string) => { pushed.push(url); const [p, h = ""] = url.split("#"); const [path, q = ""] = p.split("?"); loc.pathname = path; loc.search = q ? `?${q}` : ""; loc.hash = h ? `#${h}` : ""; } },
    addEventListener: () => {},
    dispatchEvent: () => true,
  });
  vi.resetModules();
});

describe("hash routes", () => {
  it("navigate() writes the route into the hash and drops the previous view", async () => {
    const { enableHashRoutes, navigate, hrefFor } = await import("../router");
    enableHashRoutes();
    loc.search = "?tab=findings"; loc.hash = "#/c/kestrel";
    navigate("/c/quarry");
    expect(pushed).toEqual(["/asm-console/#/c/quarry"]);   // a new route starts from its default view: no ?tab=
    expect(hrefFor("/settings")).toBe("#/settings");
  });

  it("outside hash mode nothing changes", async () => {
    const { navigate, hrefFor } = await import("../router");
    navigate("/scans/new");
    expect(pushed).toEqual(["/scans/new"]);
    expect(hrefFor("/scans/new")).toBe("/scans/new");
  });

  it("a view URL keeps the hash, so the company survives a section change", async () => {
    const { viewUrl } = await import("../viewState");
    loc.hash = "#/c/kestrel";
    expect(viewUrl({ tab: "overview", filter: {}, sec: "exposure" })).toBe("/asm-console/?sec=exposure#/c/kestrel");
    loc.hash = "";
    expect(viewUrl({ tab: "findings", filter: {} })).toBe("/asm-console/?tab=findings");   // the live app has no hash: unchanged
  });
});

describe("shiftDates", () => {
  it("moves every date by the days since the export and leaves CVE ids alone", () => {
    const out = shiftDates({ series: [{ finished_at: "2026-12-08T22:58:21+00:00", t: "CVE-2023-27997" }] }, "2026-12-13T10:00:00+00:00", new Date("2026-12-20T09:00:00Z"));
    expect(out.series[0].finished_at).toBe("2026-12-15T22:58:21+00:00");
    expect(out.series[0].t).toBe("CVE-2023-27997");
  });
  it("is a no-op without an export date", () => {
    const d = { a: "2026-12-08" };
    expect(shiftDates(d, undefined)).toBe(d);
  });
});
