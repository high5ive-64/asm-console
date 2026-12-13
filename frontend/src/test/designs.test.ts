import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { faviconSvg } from "../favicon";
import { DEFAULT_PREFS, LEGACY_KEY, PREFS_KEY, applyPrefs, getPrefs, initTheme, readPrefs, setPrefs } from "../designs";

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
    documentElement: { setAttribute: (k: string, v: string) => { attrs[k] = v; }, removeAttribute: (k: string) => { delete attrs[k]; } },
  });
});
afterEach(() => vi.unstubAllGlobals());

describe("the saved look (#181)", () => {
  it("is the Amber rail when nothing is saved", () => {
    expect(readPrefs()).toEqual({ layout: "rail", color: "amber", rail: "hover" });
  });

  it("reads a saved choice back", () => {
    store[PREFS_KEY] = JSON.stringify({ layout: "chapters", color: "violet", rail: "pinned" });
    expect(readPrefs()).toEqual({ layout: "chapters", color: "violet", rail: "pinned" });
  });

  it("falls back field by field, so one bad value keeps the rest", () => {
    store[PREFS_KEY] = JSON.stringify({ layout: "neon", color: "emerald", rail: 7 });
    expect(readPrefs()).toEqual({ layout: "rail", color: "emerald", rail: "hover" });
  });

  it("falls back to the default for unparseable or null JSON and when storage throws", () => {
    store[PREFS_KEY] = "{not json";
    expect(readPrefs()).toEqual(DEFAULT_PREFS);
    store[PREFS_KEY] = "null";
    expect(readPrefs()).toEqual(DEFAULT_PREFS);
    vi.stubGlobal("localStorage", { getItem: () => { throw new Error("denied"); } });
    expect(readPrefs()).toEqual(DEFAULT_PREFS);
  });

  it("a #177 design id keeps its colour and opens the default layout (#184)", () => {
    store[LEGACY_KEY] = "classic";
    expect(readPrefs()).toEqual({ layout: "rail", color: "classic", rail: "hover" });
    store[LEGACY_KEY] = "neon";
    expect(readPrefs()).toEqual(DEFAULT_PREFS);
  });
});

describe("showing a look (#181)", () => {
  it("Original sets only data-design, so Classic and the three shells are untouched", () => {
    applyPrefs({ layout: "rail", color: "violet", rail: "pinned" });
    applyPrefs({ layout: "original", color: "violet", rail: "hover" });
    expect(attrs).toEqual({ "data-design": "violet" });
  });

  it("the other layouts keep the colour in data-design and add the layout and rail", () => {
    applyPrefs({ layout: "rail", color: "emerald", rail: "pinned" });
    expect(attrs).toEqual({ "data-design": "emerald", "data-layout": "rail", "data-rail": "pinned" });
  });

  it("setPrefs changes only what it is given, remembers it, and retires the old key", () => {
    store[LEGACY_KEY] = "amber";
    initTheme();
    setPrefs({ color: "violet" });
    expect(getPrefs()).toEqual({ layout: "rail", color: "violet", rail: "hover" });
    expect(JSON.parse(store[PREFS_KEY])).toEqual(getPrefs());
    expect(store[LEGACY_KEY]).toBeUndefined();
  });

  it("still applies for this visit when storage is unavailable", () => {
    vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => { throw new Error("denied"); }, removeItem: () => { throw new Error("denied"); } });
    initTheme();
    setPrefs({ layout: "sidebar" });
    expect(attrs["data-layout"]).toBe("sidebar");
  });
});

describe("the tab icon (#184)", () => {
  it("is drawn in each colour's accent, and unknown colours fall back to Classic", () => {
    expect(faviconSvg("amber")).toContain('fill="#ff9f43"');
    expect(faviconSvg("emerald")).toContain('fill="#4ade80"');
    expect(faviconSvg("neon")).toContain('fill="#2f5bea"');
  });
});
