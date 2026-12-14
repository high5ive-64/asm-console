// Installed themes (#182): the list kept in this browser, and the rules for adding to it. Pure functions plus the storage
// read/write, so it is testable without a DOM. Nothing in here trusts what it reads: every stored theme is validated again.
import { Theme, compareVersions, validateTheme } from "./themeFormat";

export const THEMES_KEY = "asm-themes";
export const MAX_INSTALLED = 20;
/** `source` is the https address a theme came from, kept so it can be checked for updates; a file or pasted theme has none. */
export interface Installed { theme: Theme; source?: string }

export function readInstalled(): Installed[] {
  try {
    const arr = JSON.parse(localStorage.getItem(THEMES_KEY) ?? "[]");
    if (!Array.isArray(arr)) return [];
    const out: Installed[] = [];
    for (const e of arr.slice(0, MAX_INSTALLED)) {
      const v = validateTheme(e?.theme);
      if (!v.ok || out.some((i) => i.theme.id === v.theme.id)) continue;      // a damaged or duplicate entry is dropped, never applied
      out.push({ theme: v.theme, ...(typeof e.source === "string" && e.source.length <= 2048 ? { source: e.source } : {}) });
    }
    return out;
  } catch {
    return [];
  }
}

export function writeInstalled(list: Installed[]): void {
  try {
    localStorage.setItem(THEMES_KEY, JSON.stringify(list));
  } catch {
    /* private mode or full: the list still applies for this visit */
  }
}

export type Added = { ok: true; list: Installed[]; updated: boolean } | { ok: false; error: string };

/** Add a validated theme. The same id is an update when the version is newer, and is refused when it is not. */
export function addTheme(list: Installed[], theme: Theme, source?: string): Added {
  const at = list.findIndex((i) => i.theme.id === theme.id);
  const entry: Installed = { theme, ...(source ? { source } : {}) };
  if (at >= 0) {
    const have = list[at].theme.version;
    if (compareVersions(theme.version, have) <= 0) return { ok: false, error: `${theme.label} ${have} is already installed${compareVersions(theme.version, have) < 0 ? `, and ${theme.version} is older` : ""}` };
    return { ok: true, updated: true, list: list.map((i, n) => (n === at ? entry : i)) };
  }
  if (list.length >= MAX_INSTALLED) return { ok: false, error: `${MAX_INSTALLED} themes are installed already; remove one first` };
  return { ok: true, updated: false, list: [...list, entry] };
}
