import { beforeEach, describe, expect, it } from "vitest";

const calls: string[] = [];
let answer = 1;
import { _resetScanCache, fetchScan, invalidateScan } from "../scanData";

describe("scan data cache", () => {
  beforeEach(() => {
    calls.length = 0;
    answer = 1;
    _resetScanCache(async (path: string) => {
      calls.push(path);
      if (path.endsWith("/broken")) throw new Error("boom");
      return { n: answer };
    });
  });

  it("shares one request between every reader of a resource", async () => {
    const [a, b] = await Promise.all([fetchScan("s1", "/assets"), fetchScan("s1", "/assets")]);
    expect(a).toEqual({ n: 1 });
    expect(b).toBe(a);
    await fetchScan("s1", "/assets");
    expect(calls).toEqual(["/api/scans/s1/assets"]);
  });

  it("keeps scans apart and refetches after invalidation", async () => {
    await fetchScan("s1", "/findings");
    await fetchScan("s2", "/findings");
    answer = 2;
    invalidateScan("s1");
    expect(await fetchScan("s1", "/findings")).toEqual({ n: 2 });
    expect(await fetchScan("s2", "/findings")).toEqual({ n: 1 });
    expect(calls.filter((c) => c === "/api/scans/s1/findings")).toHaveLength(2);
  });

  it("invalidates only the named resources", async () => {
    await fetchScan("s1", "/assets");
    await fetchScan("s1", "/overview");
    invalidateScan("s1", ["/assets"]);
    await fetchScan("s1", "/assets");
    await fetchScan("s1", "/overview");
    expect(calls).toEqual(["/api/scans/s1/assets", "/api/scans/s1/overview", "/api/scans/s1/assets"]);
  });

  it("passes errors through", async () => {
    await expect(fetchScan("s1", "/broken")).rejects.toThrow("boom");
  });
});
