// How the app looks (#177, #181): a LAYOUT and a COLOUR, chosen independently, plus how the rail behaves.
//   <html data-design> is the colour (Classic is the base theme); layout "original" is that colour's own shell as shipped in #177,
//   the other layouts add <html data-layout data-rail> and are styled in layouts.css.
// Colours and layouts are plain registry entries: a theme added later (downloaded or from a marketplace) is one more entry
// here plus its tokens in CSS, with no change to the pages that read the choice.
import { useSyncExternalStore } from "react";
import { setFavicon } from "./favicon";

export const COLORS = [
  { id: "classic", label: "Classic", blurb: "The original blue, with light, dark and auto" },
  { id: "emerald", label: "Emerald", blurb: "Green-black glass, one glowing green accent" },
  { id: "violet", label: "Violet", blurb: "Charcoal and violet, soft lifted panels" },
  { id: "amber", label: "Amber", blurb: "Navy and amber, recessed chart wells" },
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
export interface Prefs { layout: LayoutId; color: ColorId; rail: RailMode }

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
      return {
        layout: isLayout(o?.layout) ? o.layout : DEFAULT_PREFS.layout,
        color: isColor(o?.color) ? o.color : DEFAULT_PREFS.color,
        rail: o?.rail === "pinned" ? "pinned" : "hover",
      };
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
  el.setAttribute("data-design", p.color);
  setFavicon(p.color);
  if (p.layout === "original") {
    el.removeAttribute("data-layout");
    el.removeAttribute("data-rail");
  } else {
    el.setAttribute("data-layout", p.layout);
    el.setAttribute("data-rail", p.rail);
  }
}

let current: Prefs = DEFAULT_PREFS;
const listeners = new Set<() => void>();

/** Read the saved choice and show it. Called before the first render, so a saved look never flashes the default. */
export function initTheme(): void {
  current = readPrefs();
  applyPrefs(current);
}

export const getPrefs = (): Prefs => current;

/** Change part of the choice: shown now, remembered in this browser, and every `usePrefs` reader updates. */
export function setPrefs(patch: Partial<Prefs>): void {
  current = { ...current, ...patch };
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
