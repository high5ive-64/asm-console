import { beforeEach, describe, expect, it } from "vitest";

const calls: string[] = [];
let answer = 1;
import { _resetScanCache, fetchScan, invalidateScan, refreshScan, watchScan } from "../scanData";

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

  describe("with a reader on screen", () => {
    const later = () => { const waiting: ((v: unknown) => void)[] = []; _resetScanCache((path) => { calls.push(path); return new Promise((r) => waiting.push(r)); }); return waiting; };
    const tick = () => new Promise((r) => setTimeout(r));

    it("says it is refreshing while it still holds the old answer, and tells the reader both times", async () => {
      const waiting = later(), seen: unknown[] = [];
      const w = watchScan("s1", "/findings", () => seen.push([w.now().data, w.now().refreshing]));
      expect(w.now()).toEqual({ data: undefined, error: undefined, refreshing: false });   // loading, not refreshing
      waiting[0]("old");
      await tick();
      invalidateScan("s1");
      expect(w.now()).toEqual({ data: "old", error: undefined, refreshing: true });
      waiting[1]("new");
      await tick();
      expect(seen).toEqual([["old", false], ["old", true], ["new", false]]);
      w.stop();
    });

    it("a write during a request asks again, and the answer from before the write never settles it", async () => {
      const waiting = later(), w = watchScan("s1", "/findings", () => {});
      waiting[0]("old");
      await tick();
      invalidateScan("s1");
      invalidateScan("s1");             // a second write before the first refetch answers
      const settled = fetchScan("s1", "/findings");
      waiting[1]("between");
      await tick();
      expect(w.now()).toMatchObject({ data: "old", refreshing: true });
      waiting[2]("new");
      expect(await settled).toBe("new");
      expect([w.now().refreshing, calls.length]).toEqual([false, 3]);
      w.stop();
    });

    it("opening the results joins the request already under way", async () => {
      const waiting = later(), w = watchScan("s1", "/findings", () => {});
      refreshScan("s1");
      waiting[0]("one");
      await tick();
      expect([w.now(), calls.length]).toEqual([{ data: "one", error: undefined, refreshing: false }, 1]);
      w.stop();
    });
  });

  it("passes errors through", async () => {
    await expect(fetchScan("s1", "/broken")).rejects.toThrow("boom");
  });
});
