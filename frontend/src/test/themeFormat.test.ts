import { describe, expect, it } from "vitest";
import { BASE_IDS, LAYOUT_IDS, TOKEN_NAMES, compareVersions, contrast, parseColor, validateTheme } from "../themeFormat";
import { COLORS, LAYOUTS } from "../designs";
import { MAX_INSTALLED, addTheme } from "../themes";

const ok = {
  format: 1, id: "midnight", label: "Midnight", blurb: "Deep blue", author: "Sam", version: "1.0.0", scheme: "dark", base: "amber", layout: "rail",
  tokens: { "--bg": "#0b0d14", "--panel": "#171a24", "--panel-2": "#1d2130", "--text": "#eceef6", "--muted": "#9ba1b6", "--border": "rgba(255,255,255,.06)",
    "--accent": "#ffa24b", "--accent-ink": "#1a1006", "--radius": "12px", "--shadow": "0 14px 40px rgba(0,0,0,.5)" },
};
const bad = (patch: object, tokens: object = {}) => validateTheme({ ...ok, ...patch, tokens: { ...ok.tokens, ...tokens } });
const errs = (v: ReturnType<typeof validateTheme>) => (v.ok ? [] : v.errors).join(" | ");

describe("the theme format (#182)", () => {
  it("accepts a well-formed theme", () => {
    const v = validateTheme(ok);
    expect(v.ok && v.theme.id).toBe("midnight");
  });
  it("keeps its allowlists in step with the registry in designs.ts", () => {
    expect([...BASE_IDS]).toEqual(COLORS.map((c) => c.id));
    expect([...LAYOUT_IDS]).toEqual(LAYOUTS.map((l) => l.id));
  });
  it.each([null, "x", 3, [], undefined])("refuses %j", (v) => expect(validateTheme(v).ok).toBe(false));

  it("refuses unknown fields and unknown tokens", () => {
    expect(errs(validateTheme({ ...ok, script: "alert(1)" }))).toContain('unknown field "script"');
    expect(errs(bad({}, { "--evil": "#fff" }))).toContain("--evil");
    expect(errs(bad({}, { "background-image": "#fff" }))).toContain("background-image");
  });
  it.each([
    "url(https://evil.example/x.png)", "red", "var(--bg)", "#12", "#gggggg", "rgb(300,0,0)", "rgb(1,2)", "hsl(400,10%,10%)",
    "#fff; background: url(x)", "#fff} body{display:none", "expression(alert(1))", "#fff /* x */", "javascript:alert(1)", "@import 'x'",
  ])("refuses the colour %j", (v) => expect(bad({}, { "--accent": v }).ok).toBe(false));
  it.each(["12", "12em", "999px", "url(x)", "12px; x", "-4px", "41px"])("refuses the radius %j", (v) => expect(bad({}, { "--radius": v }).ok).toBe(false));
  it.each(["url(x)", "0 0 0 #000; x", "0 0 0 {#000}", "0 0 var(--bg)", "0 0 calc(1px)", "0 0 0 #000 \\", "0 0 0 'a'", "x".repeat(121)])(
    "refuses the shadow %j", (v) => expect(bad({}, { "--shadow": v }).ok).toBe(false));
  it("accepts shadow none and hsl colours", () => {
    expect(bad({}, { "--shadow": "none", "--accent": "hsl(30, 100%, 65%)" }).ok).toBe(true);
  });
  it("needs the core tokens, and readable text", () => {
    const { "--text": _t, ...rest } = ok.tokens;
    expect(errs(validateTheme({ ...ok, tokens: rest }))).toContain("--text is required");
    expect(errs(bad({}, { "--text": "#101420" }))).toContain("too hard to read");
    expect(errs(bad({}, { "--accent-ink": "#ffa24c" }))).toContain("--accent-ink");
  });
  it("refuses a built-in id, a bad id, markup in text and a bad version", () => {
    expect(errs(bad({ id: "amber" }))).toContain("taken by a built-in");
    expect(bad({ id: "Has Space" }).ok).toBe(false);
    expect(bad({ label: "<img src=x onerror=alert(1)>" }).ok).toBe(false);
    expect(bad({ label: "a\u0000b" }).ok).toBe(false);
    expect(bad({ version: "1.0" }).ok).toBe(false);
    expect(bad({ scheme: "blue" }).ok).toBe(false);
    expect(bad({ base: "neon" }).ok).toBe(false);
    expect(bad({ layout: "grid" }).ok).toBe(false);
  });
  it("defaults the base by scheme and drops nothing it should keep", () => {
    const dark = validateTheme({ ...ok, base: undefined, layout: undefined });
    const light = validateTheme({ ...ok, base: undefined, scheme: "light", tokens: { ...ok.tokens, "--bg": "#ffffff", "--panel": "#f3f5f9", "--panel-2": "#eef1f6", "--text": "#141924", "--muted": "#5b6478" } });
    expect(dark.ok && dark.theme.base).toBe("amber");
    expect(light.ok && light.theme.base).toBe("classic");
  });
  it("lists only tokens that exist in the stylesheets", () => {
    expect(TOKEN_NAMES.length).toBeGreaterThan(25);
    expect(new Set(TOKEN_NAMES).size).toBe(TOKEN_NAMES.length);
  });
});

describe("colours and versions", () => {
  it("parses hex, rgb and hsl, ignoring alpha", () => {
    expect(parseColor("#fff")).toEqual([255, 255, 255]);
    expect(parseColor("#ff000080")).toEqual([255, 0, 0]);
    expect(parseColor("rgba(1, 2, 3, .5)")).toEqual([1, 2, 3]);
    expect(parseColor("hsl(0, 100%, 50%)")).toEqual([255, 0, 0]);
    expect(parseColor("blue")).toBeNull();
  });
  it("computes WCAG contrast", () => {
    expect(contrast([0, 0, 0], [255, 255, 255])).toBeCloseTo(21, 0);
    expect(contrast([10, 10, 10], [10, 10, 10])).toBe(1);
  });
  it("compares versions numerically", () => {
    expect(compareVersions("1.10.0", "1.9.0")).toBeGreaterThan(0);
    expect(compareVersions("1.0.0", "1.0.0")).toBe(0);
    expect(compareVersions("0.9.9", "1.0.0")).toBeLessThan(0);
  });
});

describe("the installed list (#182)", () => {
  const t = (version: string, id = "midnight") => { const v = validateTheme({ ...ok, id, version }); if (!v.ok) throw new Error(v.errors.join()); return v.theme; };
  it("adds, updates when newer and refuses the same or an older version", () => {
    const a = addTheme([], t("1.0.0"));
    expect(a.ok && a.updated).toBe(false);
    const list = a.ok ? a.list : [];
    expect(addTheme(list, t("1.0.0")).ok).toBe(false);
    expect(addTheme(list, t("0.9.0")).ok).toBe(false);
    const b = addTheme(list, t("1.1.0"), "https://x.example/t.json");
    expect(b.ok && b.updated && b.list[0].theme.version === "1.1.0" && b.list[0].source).toBe("https://x.example/t.json");
  });
  it(`stops at ${MAX_INSTALLED} themes`, () => {
    let list: ReturnType<typeof addTheme> extends infer R ? (R extends { ok: true; list: infer L } ? L : never) : never = [];
    for (let i = 0; i < MAX_INSTALLED; i++) { const r = addTheme(list, t("1.0.0", `theme-${i}`)); if (!r.ok) throw new Error(r.error); list = r.list; }
    expect(addTheme(list, t("1.0.0", "one-more")).ok).toBe(false);
  });
});
