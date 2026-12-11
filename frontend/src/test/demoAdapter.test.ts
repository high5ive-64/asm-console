import { describe, expect, it } from "vitest";
import PATHS from "../demo_paths.json";
import SNAP from "../demo_snapshot.json";
import { ageless, DemoRefusal, DemoSnapshot, isServedPath, resolveDemo } from "../demoAdapter";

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

describe("ageless demo dates (#103)", () => {
  const at = (iso: string) => new Date(iso);
  const tiny: DemoSnapshot = {
    scanId: "demo", exported_at: "2026-12-11T14:38:10+00:00",
    meta: { finished_at: "2026-12-04T15:03:47+00:00" },
    endpoints: { "/x": { tls_expiry: "2026-12-21", cve: "CVE-2024-21762", ref: "vpn:443 notAfter 2026-12-31", n: 3, ok: true, none: null } },
  };

  it("moves every date by whole days since export, so 'today' is the export day", () => {
    const s = ageless(tiny, at("2027-03-01T09:00:00Z"));
    const x = s.endpoints["/x"] as Record<string, unknown>;
    expect(s.meta.finished_at).toBe("2027-02-22T15:03:47+00:00"); // time of day kept
    expect(x.tls_expiry).toBe("2027-03-11"); // still 10 days ahead of "today"
    expect(x.ref).toBe("vpn:443 notAfter 2027-03-21"); // dates inside text move too
    expect(x.cve).toBe("CVE-2024-21762"); // ids that only look date-ish don't
    expect([x.n, x.ok, x.none]).toEqual([3, true, null]);
    expect(s.exported_at!.slice(0, 10)).toBe("2027-03-01");
  });

  it("leaves a snapshot alone on its export day or without an export stamp", () => {
    expect(ageless(tiny, at("2026-12-11T23:59:00Z"))).toBe(tiny);
    const { exported_at: _, ...old } = tiny;
    expect(ageless(old, at("2030-01-01T00:00:00Z"))).toBe(old);
  });

  it("keeps the bundled snapshot's TLS days-left stable whatever the viewer's clock", () => {
    expect(snap.exported_at, "re-export the snapshot: tools/export_demo_snapshot.py").toBeTruthy();
    const left = (s: DemoSnapshot, now: Date) =>
      ((s.endpoints["/assets"] as { assets: { tls_expiry?: string }[] }).assets.map((a) => a.tls_expiry).filter(Boolean) as string[])
        .map((d) => Math.round((Date.parse(d) - Date.parse(now.toISOString().slice(0, 10))) / 86_400_000));
    const exportDay = at(snap.exported_at!);
    const later = at("2031-06-15T12:00:00Z");
    expect(left(ageless(snap, later), later)).toEqual(left(snap, exportDay));
  });
});
