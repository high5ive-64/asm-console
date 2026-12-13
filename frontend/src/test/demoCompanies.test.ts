import { beforeEach, describe, expect, it, vi } from "vitest";

// The demo's data files come from a CDN that once answered 200 with an empty body (#188). The loader retries once, uncached.
const calls: { url: string; cache?: string }[] = [];
const reply = (bodies: string[]) => {
  calls.length = 0;
  vi.stubGlobal("document", { baseURI: "https://example.test/asm-console/" });
  vi.stubGlobal("fetch", async (url: string, init?: { cache?: string }) => {
    calls.push({ url, cache: init?.cache });
    const body = bodies[Math.min(calls.length - 1, bodies.length - 1)];
    return { ok: true, status: 200, text: async () => body };
  });
};
beforeEach(() => vi.resetModules());

describe("getJson", () => {
  it("reads a good file with one request", async () => {
    reply(['{"a":1}']);
    const { getJson } = await import("../demoCompanies");
    expect(await getJson("companies/index.json")).toEqual({ a: 1 });
    expect(calls).toEqual([{ url: "https://example.test/asm-console/assets/companies/index.json", cache: "default" }]);
  });

  it("retries an empty body once, bypassing the cache", async () => {
    reply(["", '{"a":2}']);
    const { getJson } = await import("../demoCompanies");
    expect(await getJson("companies/kestrel.json")).toEqual({ a: 2 });
    expect(calls.map((c) => c.cache)).toEqual(["default", "reload"]);
  });

  it("retries an unreadable body, and gives up after the retry", async () => {
    reply(["<html>", ""]);
    const { getJson } = await import("../demoCompanies");
    await expect(getJson("companies/lumen.json")).rejects.toThrow(/empty or unreadable/);
    expect(calls).toHaveLength(2);
  });

  it("doesn't cache a failure: the next call asks again", async () => {
    reply(["", ""]);
    const { loadCompanies } = await import("../demoCompanies");
    await expect(loadCompanies()).rejects.toThrow();
    reply([JSON.stringify({ exported_at: "2026-12-13T00:00:00+00:00", companies: [{ slug: "x" }] })]);
    expect((await loadCompanies()).map((c) => c.slug)).toEqual(["x"]);
  });
});
