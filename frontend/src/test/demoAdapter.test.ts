import { describe, expect, it } from "vitest";
import PATHS from "../demo_paths.json";
import SNAP from "../demo_snapshot.json";
import { DemoRefusal, DemoSnapshot, isServedPath, resolveDemo } from "../demoAdapter";

const snap = SNAP as unknown as DemoSnapshot;
const get = (p: string, standalone = true) => resolveDemo(snap, `/api/scans/demo${p}`, "GET", standalone);
const refusal = (f: () => unknown): DemoRefusal => {
  try {
    f();
  } catch (e) {
    if (e instanceof DemoRefusal) return e;
    throw e;
  }
  throw new Error("expected a refusal");
};

describe("snapshot adapter", () => {
  it("serves every path demo_paths.json lists, for every asset and finding", () => {
    for (const p of PATHS.scan) expect(get(p), p).toBeDefined();
    const findings = (snap.endpoints["/findings"] as { findings: { id: number }[] }).findings;
    for (const f of findings) for (const p of PATHS.per_finding) expect(get(p.replace("{id}", String(f.id)))).toBeDefined();
  });

  it("holds nothing the shared path list doesn't describe", () => {
    const extra = Object.keys(snap.endpoints).filter((k) => !isServedPath(k) && !k.startsWith("/ai-export:") && k !== "/series");
    expect(extra).toEqual([]);
  });

  it("refuses unknown paths loudly, naming them", () => {
    const e = refusal(() => get("/no-such-thing"));
    expect(e.status).toBe(404);
    expect(e.message).toContain("/no-such-thing");
    expect(refusal(() => get("/findings/999999999")).message).toContain("re-export");
  });

  it("is read-only, and says what it can't do", () => {
    expect(refusal(() => resolveDemo(snap, "/api/scans/demo/findings", "PATCH", true)).status).toBe(405);
    expect(refusal(() => get("/files?path=")).status).toBe(501);
    expect(refusal(() => get("/report?kind=master")).status).toBe(501);
  });

  it("leaves real scans to the server inside the app, and answers alone when standalone", () => {
    expect(resolveDemo(snap, "/api/scans/abc123/overview", "GET", false)).toBeUndefined();
    expect(refusal(() => resolveDemo(snap, "/api/tech/eol?name=x", "GET", true)).status).toBe(404);
    expect(resolveDemo(snap, "/api/stages", "GET", true)).toBe(snap.stages);
  });

  it("assembles the Copy-for-AI export from its stored pieces", () => {
    const r = get("/ai-export?format=md&detail=core&preamble=0") as { content: string; format: string };
    expect(r.format).toBe("md");
    expect(r.content).toBe(snap.endpoints["/ai-export:core:md"]);
  });
});
