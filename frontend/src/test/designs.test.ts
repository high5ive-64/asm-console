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

describe("Try the new Work screens", () => {
  it("is on unless it was turned off, and only false turns it off", () => {
    expect(readPrefs().work).toBeUndefined();
    for (const work of [true, "false", 0]) {
      store[PREFS_KEY] = JSON.stringify({ layout: "rail", color: "amber", rail: "hover", work });
      expect(readPrefs().work).toBeUndefined();
    }
  });

  it("stays off once turned off, through a change of colour, and on leaves nothing behind", () => {
    initTheme();
    setPrefs({ work: false });
    setPrefs({ color: "violet" });
    expect(readPrefs()).toEqual({ layout: "rail", color: "violet", rail: "hover", work: false });
    setPrefs({ work: undefined });
    expect(JSON.parse(store[PREFS_KEY])).toEqual({ layout: "rail", color: "violet", rail: "hover" });
  });
});

describe("single-letter keys", () => {
  it("are on unless turned off, and only false turns them off", () => {
    expect(readPrefs().keys).toBeUndefined();
    store[PREFS_KEY] = JSON.stringify({ layout: "rail", color: "amber", rail: "hover", keys: 0 });
    expect(readPrefs().keys).toBeUndefined();
    initTheme();
    setPrefs({ keys: false });
    expect(readPrefs().keys).toBe(false);
    setPrefs({ keys: undefined });
    expect(JSON.parse(store[PREFS_KEY])).not.toHaveProperty("keys");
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

describe("installed themes (#182)", () => {
  let props: Record<string, string>;
  const theme = {
    format: 1, id: "midnight", label: "Midnight", version: "1.0.0", scheme: "dark", base: "violet", layout: "sidebar",
    tokens: { "--bg": "#0b0d14", "--panel": "#171a24", "--panel-2": "#1d2130", "--text": "#eceef6", "--muted": "#9ba1b6", "--border": "#262a3a", "--accent": "#ffa24b", "--accent-ink": "#1a1006" },
  };
  beforeEach(() => {
    props = {};
    vi.stubGlobal("document", {
      documentElement: {
        setAttribute: (k: string, v: string) => { attrs[k] = v; }, removeAttribute: (k: string) => { delete attrs[k]; },
        style: { setProperty: (k: string, v: string) => { props[k] = v; }, removeProperty: (k: string) => { delete props[k]; } },
      },
    });
  });
  const install = async () => {
    const { installTheme } = await import("../designs");
    const { validateTheme } = await import("../themeFormat");
    const v = validateTheme(theme);
    if (!v.ok) throw new Error(v.errors.join());
    return installTheme(v.theme, "https://themes.example/midnight.json");
  };

  it("applies an installed theme's tokens and base skin, and removes exactly those when leaving it", async () => {
    initTheme();
    expect((await install()).ok).toBe(true);
    const { selectTheme } = await import("../designs");
    selectTheme("midnight");
    expect(attrs["data-design"]).toBe("violet");
    expect(attrs["data-layout"]).toBe("sidebar");
    expect(props["--accent"]).toBe("#ffa24b");
    expect(props["color-scheme"]).toBe("dark");
    expect(getPrefs()).toMatchObject({ theme: "midnight", color: "violet", layout: "sidebar" });
    setPrefs({ color: "emerald" });                       // a built-in colour leaves the theme
    expect(getPrefs().theme).toBeUndefined();
    expect(props).toEqual({});
    expect(attrs["data-design"]).toBe("emerald");
  });

  it("is remembered, and survives a reload", async () => {
    initTheme(); await install();
    const { selectTheme } = await import("../designs");
    selectTheme("midnight");
    initTheme();
    expect(getPrefs().theme).toBe("midnight");
    expect(props["--bg"]).toBe("#0b0d14");
  });

  it("falls back to Amber when the theme is gone, damaged or no longer valid", async () => {
    initTheme(); await install();
    const { selectTheme } = await import("../designs");
    selectTheme("midnight");
    store["asm-themes"] = JSON.stringify([{ theme: { ...theme, tokens: { ...theme.tokens, "--accent": "url(https://evil.example/x)" } } }]);
    initTheme();
    expect(getPrefs().theme).toBeUndefined();
    expect(getPrefs().color).toBe("amber");
    expect(props).toEqual({});
    store["asm-themes"] = "not json";
    initTheme();
    expect(getPrefs().color).toBe("amber");
  });

  it("removing the theme in use returns to Amber", async () => {
    initTheme(); await install();
    const { selectTheme, removeTheme, getInstalled } = await import("../designs");
    selectTheme("midnight");
    removeTheme("midnight");
    expect(getInstalled()).toEqual([]);
    expect(getPrefs()).toMatchObject({ color: "amber" });
    expect(getPrefs().theme).toBeUndefined();
    expect(props).toEqual({});
    expect(JSON.parse(store["asm-themes"])).toEqual([]);
  });

  it("the tab icon takes the theme's accent", () => {
    expect(faviconSvg("violet", ["#ffa24b", "#1a1006"])).toContain('fill="#ffa24b"');
  });
});
