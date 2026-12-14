// The installable theme format (#182) and its validator. A theme is data, never code: a name, a light or dark scheme, an
// optional base skin and layout, and colour tokens. Every theme is validated here before it is stored or applied, whether
// it came from a file, pasted text or a URL, so a hostile file can't do more than pick colours. The CSP already forbids
// inline styles and remote CSS; the allowlist below is the second wall: only these token names, only these value shapes.
//
//   { "format": 1, "id": "midnight", "label": "Midnight", "blurb": "…", "author": "…", "version": "1.0.0",
//     "scheme": "dark", "base": "amber", "layout": "rail", "tokens": { "--bg": "#0b0d14", "--accent": "#ffa24b", … } }
//
// This file imports nothing, so it can be tested alone; BASE_IDS and LAYOUT_IDS are checked against the registry in
// designs.ts by a unit test, so they can't drift.

export const THEME_FORMAT = 1;
export const BASE_IDS = ["classic", "emerald", "violet", "amber"] as const;
export const LAYOUT_IDS = ["rail", "sidebar", "chapters", "original"] as const;
export const MAX_THEME_BYTES = 64 * 1024;

/** The colour tokens a theme may set. REQUIRED ones must be present; the rest fall back to the base skin. */
export const COLOR_TOKENS = [
  "--bg", "--panel", "--panel-2", "--panel-3", "--text", "--muted", "--faint", "--border", "--border-strong",
  "--accent", "--accent-ink", "--accent-soft", "--g1", "--g2", "--good", "--good-bg", "--warn", "--warn-bg",
  "--bad", "--bad-bg", "--info", "--info-bg", "--high", "--ai", "--neutral", "--well", "--well-border",
] as const;
export const RADIUS_TOKENS = ["--radius", "--radius-card", "--radius-panel"] as const;
export const SHADOW_TOKENS = ["--shadow", "--elev-2"] as const;
export const REQUIRED_TOKENS = ["--bg", "--panel", "--panel-2", "--text", "--muted", "--border", "--accent", "--accent-ink"] as const;
export const TOKEN_NAMES: readonly string[] = [...COLOR_TOKENS, ...RADIUS_TOKENS, ...SHADOW_TOKENS];

export type Scheme = "dark" | "light";
export interface Theme {
  format: 1;
  id: string;
  label: string;
  blurb?: string;
  author?: string;
  version: string;
  scheme: Scheme;
  base: (typeof BASE_IDS)[number];
  layout?: (typeof LAYOUT_IDS)[number];
  tokens: Record<string, string>;
}
export type Validated = { ok: true; theme: Theme } | { ok: false; errors: string[] };

const HEX = /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
const ALPHA = String.raw`(?:0|1|0?\.\d{1,3}|1\.0{1,3})`;
const RGB = new RegExp(String.raw`^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(?:,\s*${ALPHA}\s*)?\)$`, "i");
const HSL = new RegExp(String.raw`^hsla?\(\s*(\d{1,3}(?:\.\d+)?)\s*,\s*(\d{1,3}(?:\.\d+)?)%\s*,\s*(\d{1,3}(?:\.\d+)?)%\s*(?:,\s*${ALPHA}\s*)?\)$`, "i");
const RADIUS = /^(?:\d{1,2}(?:\.\d{1,2})?)px$/;
const SHADOW_CHARS = /^[0-9a-z#.,()% -]+$/i;          // no quotes, slashes, semicolons, braces, backslashes or @
const SHADOW_BANNED = /url|image|expression|var\(|env\(|attr\(|calc|import|javascript/i;
const ID = /^[a-z0-9][a-z0-9-]{1,31}$/;
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;
const plain = (v: string): boolean => ![...v].some((c) => c < " " || c === "<" || c === ">");   // names and blurbs are shown as text, never as markup

type RGBA = [number, number, number];

/** A colour token's value as red, green and blue, or null when it isn't one of the allowed shapes. Alpha is ignored. */
export function parseColor(v: string): RGBA | null {
  const s = v.trim();
  if (HEX.test(s)) {
    let h = s.slice(1);
    if (h.length <= 4) h = [...h].map((c) => c + c).join("");
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
  }
  const m = RGB.exec(s);
  if (m) {
    const c = [Number(m[1]), Number(m[2]), Number(m[3])];
    return c.every((x) => x <= 255) ? (c as RGBA) : null;
  }
  const h = HSL.exec(s);
  if (h) {
    const [hh, ss, ll] = [Number(h[1]), Number(h[2]), Number(h[3])];
    if (hh > 360 || ss > 100 || ll > 100) return null;
    const a = (ss / 100) * Math.min(ll / 100, 1 - ll / 100);
    const f = (n: number) => { const k = (n + hh / 30) % 12; return Math.round(255 * (ll / 100 - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)))); };
    return [f(0), f(8), f(4)];
  }
  return null;
}

const lum = ([r, g, b]: RGBA): number => {
  const c = [r, g, b].map((x) => { const s = x / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
/** WCAG contrast ratio of two colours (1 to 21). */
export function contrast(a: RGBA, b: RGBA): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const isColorToken = (k: string): boolean => (COLOR_TOKENS as readonly string[]).includes(k);
const isRadiusToken = (k: string): boolean => (RADIUS_TOKENS as readonly string[]).includes(k);

export function validateTheme(input: unknown): Validated {
  const errors: string[] = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, errors: ["a theme file is a JSON object"] };
  const o = input as Record<string, unknown>;
  const allowed = new Set(["format", "id", "label", "blurb", "author", "version", "scheme", "base", "layout", "tokens"]);
  for (const k of Object.keys(o)) if (!allowed.has(k)) errors.push(`unknown field "${k.slice(0, 40)}"`);

  if (o.format !== THEME_FORMAT) errors.push(`format must be ${THEME_FORMAT}`);
  const str = (k: string, max: number, optional = false): string | undefined => {
    const v = o[k];
    if (v === undefined && optional) return undefined;
    if (typeof v !== "string" || !v.trim() || v.length > max || !plain(v)) { errors.push(`${k} must be 1 to ${max} characters of plain text`); return undefined; }
    return v.trim();
  };
  const id = typeof o.id === "string" && ID.test(o.id) ? o.id : (errors.push("id must be 2 to 32 characters: lower-case letters, digits and hyphens"), undefined);
  if (id && (BASE_IDS as readonly string[]).includes(id)) errors.push(`id "${id}" is taken by a built-in colour`);
  const label = str("label", 32);
  const blurb = str("blurb", 120, true);
  const author = str("author", 40, true);
  const version = typeof o.version === "string" && VERSION.test(o.version) ? o.version : (errors.push("version must look like 1.0.0"), undefined);
  const scheme = o.scheme === "dark" || o.scheme === "light" ? o.scheme : (errors.push('scheme must be "dark" or "light"'), undefined);
  let base: Theme["base"] = scheme === "light" ? "classic" : "amber";
  if (o.base !== undefined) {
    if ((BASE_IDS as readonly string[]).includes(o.base as string)) base = o.base as Theme["base"];
    else errors.push(`base must be one of ${BASE_IDS.join(", ")}`);
  }
  let layout: Theme["layout"];
  if (o.layout !== undefined) {
    if ((LAYOUT_IDS as readonly string[]).includes(o.layout as string)) layout = o.layout as Theme["layout"];
    else errors.push(`layout must be one of ${LAYOUT_IDS.join(", ")}`);
  }

  const tokens: Record<string, string> = {};
  const t = o.tokens;
  if (!t || typeof t !== "object" || Array.isArray(t)) errors.push("tokens must be an object");
  else {
    for (const [k, v] of Object.entries(t as Record<string, unknown>)) {
      if (!TOKEN_NAMES.includes(k)) { errors.push(`token "${k.slice(0, 40)}" is not one a theme may set`); continue; }
      if (typeof v !== "string") { errors.push(`${k} must be text`); continue; }
      const val = v.trim();
      if (isColorToken(k)) {
        if (!parseColor(val)) errors.push(`${k} must be a #hex, rgb() or hsl() colour`);
        else tokens[k] = val;
      } else if (isRadiusToken(k)) {
        if (!RADIUS.test(val) || parseFloat(val) > 40) errors.push(`${k} must be a size such as 12px, at most 40px`);
        else tokens[k] = val;
      } else if (val.toLowerCase() === "none") tokens[k] = "none";
      else if (val.length > 120 || !SHADOW_CHARS.test(val) || SHADOW_BANNED.test(val)) errors.push(`${k} must be "none" or a plain shadow such as 0 14px 40px rgba(0,0,0,.5)`);
      else tokens[k] = val;
    }
    for (const k of REQUIRED_TOKENS) if (!(k in tokens) && !errors.some((e) => e.startsWith(k))) errors.push(`${k} is required`);
    const [bg, text, accent, ink] = ["--bg", "--text", "--accent", "--accent-ink"].map((k) => (tokens[k] ? parseColor(tokens[k]) : null));
    if (bg && text && contrast(bg, text) < 4.5) errors.push(`--text on --bg is too hard to read (contrast ${contrast(bg, text).toFixed(1)}:1, at least 4.5:1)`);
    if (accent && ink && contrast(accent, ink) < 3) errors.push(`--accent-ink on --accent is too hard to read (contrast ${contrast(accent, ink).toFixed(1)}:1, at least 3:1)`);
  }

  if (errors.length || !id || !label || !version || !scheme) return { ok: false, errors: errors.slice(0, 12) };
  return { ok: true, theme: { format: 1, id, label, ...(blurb ? { blurb } : {}), ...(author ? { author } : {}), version, scheme, base, ...(layout ? { layout } : {}), tokens } };
}

/** Compare two x.y.z versions: negative when a is older than b. */
export function compareVersions(a: string, b: string): number {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}
