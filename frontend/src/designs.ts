// How the app looks (#177, #181): a LAYOUT and a COLOUR, chosen independently, plus how the rail behaves.
//   <html data-design> is the colour (Classic is the base theme); layout "original" is that colour's own shell as shipped in #177,
//   the other layouts add <html data-layout data-rail> and are styled in layouts.css.
// Colours and layouts are plain registry entries: a theme added later (downloaded or from a marketplace) is one more entry
// here plus its tokens in CSS, with no change to the pages that read the choice.
import { useSyncExternalStore } from "react";
import { setFavicon } from "./favicon";
import { Installed, addTheme, readInstalled, writeInstalled } from "./themes";
import { Theme } from "./themeFormat";

export const COLORS = [
  { id: "classic", label: "Classic", blurb: "The original blue, with light, dark and auto" },
  { id: "emerald", label: "Emerald", blurb: "Green glass with one glowing green accent" },
  { id: "violet", label: "Violet", blurb: "Violet accent, soft lifted panels" },
  { id: "amber", label: "Amber", blurb: "Warm amber accent, recessed chart wells" },
] as const;
export type ColorId = (typeof COLORS)[number]["id"];

export const LAYOUTS = [
  { id: "rail", label: "Rail", blurb: "Icon rail that slides out. Splits the Overview into sections." },
  { id: "sidebar", label: "Sidebar", blurb: "Full sidebar with a description for each section." },
  { id: "chapters", label: "Chapters", blurb: "Numbered chapters; the Overview reads top to bottom." },
  { id: "original", label: "Original", blurb: "Each colour's own shell, as first released." },
] as const;
export type LayoutId = (typeof LAYOUTS)[number]["id"];

export type RailMode = "hover" | "pinned";
/** theme: the id of an installed theme (#182); color is then its base skin. work: false when "the new Work screens" are turned off, otherwise absent (they are the default).
 *  keys: false when single-letter keys are turned off, otherwise absent. */
export interface Prefs { layout: LayoutId; color: ColorId; rail: RailMode; theme?: string; work?: false; keys?: false }

export const DEFAULT_PREFS: Prefs = { layout: "rail", color: "amber", rail: "hover" };
export const PREFS_KEY = "asm-theme-prefs";
export const LEGACY_KEY = "asm-design";   // #177: a single design id; read once and replaced by PREFS_KEY

const isColor = (v: unknown): v is ColorId => COLORS.some((c) => c.id === v);
const isLayout = (v: unknown): v is LayoutId => LAYOUTS.some((l) => l.id === v);

/** The saved choice. Each field falls back on its own, so one bad value never resets the rest; a #177 design id
 *  keeps its colour and opens the default layout (#184); nothing saved, or storage unavailable, is the default. */
export function readPrefs(): Prefs {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) {
      const o = JSON.parse(raw) as Partial<Prefs> | null;
      const p: Prefs = {
        layout: isLayout(o?.layout) ? o.layout : DEFAULT_PREFS.layout,
        color: isColor(o?.color) ? o.color : DEFAULT_PREFS.color,
        rail: o?.rail === "pinned" ? "pinned" : "hover",
        ...(o?.work === false ? { work: false } : {}),
        ...(o?.keys === false ? { keys: false } : {}),
      };
      if (typeof o?.theme === "string") {
        const t = readInstalled().find((i) => i.theme.id === o.theme);
        if (t) { p.theme = t.theme.id; p.color = t.theme.base; }
        else p.color = DEFAULT_PREFS.color;          // a theme that is gone or no longer valid falls back to Amber (#182)
      }
      return p;
    }
    const old = localStorage.getItem(LEGACY_KEY);
    if (isColor(old)) return { ...DEFAULT_PREFS, color: old };
  } catch {
    /* unreadable: the default */
  }
  return DEFAULT_PREFS;
}

/** Put a choice on <html>. data-design always carries the colour (its tokens and component skin: cards, tabs, buttons);
 *  the other layouts add data-layout and data-rail, and layouts.css replaces only the shell. Classic's skin is the base theme. */
export function applyPrefs(p: Prefs): void {
  const el = document.documentElement;
  const t = p.theme ? installed.find((i) => i.theme.id === p.theme)?.theme : undefined;
  el.setAttribute("data-design", t ? t.base : p.color);
  applyTokens(el, t);
  setFavicon(p.color, t && t.tokens["--accent"] && t.tokens["--accent-ink"] ? [t.tokens["--accent"], t.tokens["--accent-ink"]] : undefined);
  if (p.layout === "original") {
    el.removeAttribute("data-layout");
    el.removeAttribute("data-rail");
  } else {
    el.setAttribute("data-layout", p.layout);
    el.setAttribute("data-rail", p.rail);
  }
}

// An installed theme is its base skin plus a few validated tokens, set on <html> through the style API (the CSP forbids style
// attributes in markup, not this). Switching away removes exactly what was set, so nothing leaks into the next look.
let installed: Installed[] = [];
let applied: string[] = [];
function applyTokens(el: HTMLElement, t?: Theme): void {
  const s = el.style;
  if (!s) return;
  applied.forEach((k) => s.removeProperty(k));
  applied = [];
  s.removeProperty("color-scheme");
  if (!t) return;
  s.setProperty("color-scheme", t.scheme);
  for (const [k, v] of Object.entries(t.tokens)) { s.setProperty(k, v); applied.push(k); }
}

let current: Prefs = DEFAULT_PREFS;
const listeners = new Set<() => void>();

/** Read the saved choice and show it. Called before the first render, so a saved look never flashes the default. */
export function initTheme(): void {
  installed = readInstalled();
  current = readPrefs();
  applyPrefs(current);
}

export const getPrefs = (): Prefs => current;

/** Change part of the choice: shown now, remembered in this browser, and every `usePrefs` reader updates. */
export function setPrefs(patch: Partial<Prefs>): void {
  current = { ...current, ...patch };
  if ("color" in patch && !("theme" in patch)) delete current.theme;    // choosing a built-in colour leaves any installed theme
  applyPrefs(current);
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify(current));
    localStorage.removeItem(LEGACY_KEY);
  } catch {
    /* private mode: the choice still applies for this visit */
  }
  listeners.forEach((l) => l());
}

export function usePrefs(): Prefs {
  return useSyncExternalStore((l) => { listeners.add(l); return () => { listeners.delete(l); }; }, getPrefs, getPrefs);
}

export const getInstalled = (): Installed[] => installed;
export function useInstalled(): Installed[] {
  return useSyncExternalStore((l) => { listeners.add(l); return () => { listeners.delete(l); }; }, getInstalled, getInstalled);
}

/** Add or update a theme the caller has already validated. An update to the theme in use shows at once. */
export function installTheme(theme: Theme, source?: string): { ok: true; updated: boolean } | { ok: false; error: string } {
  const r = addTheme(installed, theme, source);
  if (!r.ok) return r;
  installed = r.list;
  writeInstalled(installed);
  applyPrefs(current);
  listeners.forEach((l) => l());
  return { ok: true, updated: r.updated };
}

/** Remove a theme; if it was in use, the look falls back to Amber, the default colour. */
export function removeTheme(id: string): void {
  installed = installed.filter((i) => i.theme.id !== id);
  writeInstalled(installed);
  if (current.theme === id) setPrefs({ color: DEFAULT_PREFS.color });
  else listeners.forEach((l) => l());
}

/** Use an installed theme: its base skin, and its layout when it names one. */
export function selectTheme(id: string): void {
  const t = installed.find((i) => i.theme.id === id)?.theme;
  if (t) setPrefs({ color: t.base, theme: t.id, ...(t.layout ? { layout: t.layout } : {}) });
}
