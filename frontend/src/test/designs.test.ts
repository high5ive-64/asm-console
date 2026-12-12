import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DESIGN_KEY, applyDesign, readDesign } from "../designs";

// vitest runs in node, so the two browser globals the module touches are replaced with small fakes.
let store: Record<string, string>;
let attrs: Record<string, string>;
beforeEach(() => {
  store = {};
  attrs = {};
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => store[k] ?? null,
    setItem: (k: string, v: string) => { store[k] = v; },
    removeItem: (k: string) => { delete store[k]; },
  });
  vi.stubGlobal("document", {
    documentElement: { setAttribute: (k: string, v: string) => { attrs[k] = v; }, },
  });
});
afterEach(() => vi.unstubAllGlobals());

describe("the saved design (#177)", () => {
  it("is Amber when nothing is saved", () => {
    expect(readDesign()).toBe("amber");
  });

  it("reads each known design back", () => {
    for (const id of ["classic", "emerald", "violet", "amber"]) {
      store[DESIGN_KEY] = id;
      expect(readDesign()).toBe(id);
    }
  });

  it("falls back to Amber for a value it doesn't know", () => {
    store[DESIGN_KEY] = "neon";
    expect(readDesign()).toBe("amber");
  });

  it("falls back to Amber when storage throws (private mode)", () => {
    vi.stubGlobal("localStorage", { getItem: () => { throw new Error("denied"); } });
    expect(readDesign()).toBe("amber");
  });
});

describe("applying a design (#177)", () => {
  it("sets the attribute and remembers the choice", () => {
    applyDesign("violet");
    expect(attrs["data-design"]).toBe("violet");
    expect(store[DESIGN_KEY]).toBe("violet");
  });

  it("remembers Classic too, since it is no longer the default", () => {
    applyDesign("classic");
    expect(attrs["data-design"]).toBe("classic");
    expect(store[DESIGN_KEY]).toBe("classic");
  });

  it("still applies for this visit when storage is unavailable", () => {
    vi.stubGlobal("localStorage", { setItem: () => { throw new Error("denied"); } });
    applyDesign("emerald");
    expect(attrs["data-design"]).toBe("emerald");
  });
});
