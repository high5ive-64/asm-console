// The invented companies of the public demo (#185): an index (name, blurb, and each company's scan history) and one snapshot
// per company, fetched when it is opened so the page stays light. Data layer: no UI imports.
import { DemoSnapshot, shiftDates } from "./demoAdapter";

export interface SeriesPoint {
  id: string;
  finished_at: string;
  rag: "red" | "amber" | "green";
  severity: Record<string, number>;
  high_critical: number;
  medium: number;
  low: number;
  hosts_in_scope: number;
}
export interface Company {
  slug: string;
  domain: string;
  label: string;
  blurb: string;
  /** Path of the company's snapshot under assets/. */
  file: string;
  scanId: string;
  series: SeriesPoint[];
}

// relative to the page, so it works under GitHub Pages' /<repo>/ sub-path
const assetUrl = (file: string): string => new URL(`assets/${file}`, document.baseURI).toString();
/** A JSON file. An empty or unreadable body (a CDN once served 0-byte 200s, and browsers keep those for minutes) gets one retry
 *  that bypasses the cache, so a bad copy can't leave the demo saying its data didn't load (#188). */
export async function getJson<T>(file: string): Promise<T> {
  for (const cache of ["default", "reload"] as const) {
    const r = await fetch(assetUrl(file), { cache });
    const text = r.ok ? await r.text() : "";
    if (text.trim()) {
      try { return JSON.parse(text) as T; } catch { /* unreadable: try once more, uncached */ }
    }
  }
  throw new Error(`${file}: empty or unreadable`);
}

/** The same incident can leave an empty stylesheet in the cache, and the page then shows as plain text. If no style has applied,
 *  fetch the stylesheet again bypassing the cache and swap in a fresh <link> (#188). */
export async function healStylesheet(): Promise<void> {
  const link = document.querySelector<HTMLLinkElement>('link[rel="stylesheet"]');
  if (!link) return;
  if (!link.sheet) {   // still loading: judge it once it has
    await new Promise<void>((done) => {
      link.addEventListener("load", () => done(), { once: true });
      link.addEventListener("error", () => done(), { once: true });
      setTimeout(done, 3000);
    });
  }
  if (getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()) return;   // --bg is a base token: styled
  try { await fetch(link.href, { cache: "reload" }); } catch { return; }
  const fresh = link.cloneNode() as HTMLLinkElement;
  fresh.addEventListener("load", () => link.remove(), { once: true });
  link.after(fresh);
}

let index: Promise<Company[]> | null = null;
/** Every demo company, with its dates moved to today like the snapshots' (see shiftDates). */
export function loadCompanies(): Promise<Company[]> {
  index ??= getJson<{ exported_at: string; companies: Company[] }>("companies/index.json")
    .then((ix) => shiftDates(ix, ix.exported_at).companies)
    .catch((e) => { index = null; throw e; });
  return index;
}

const snaps = new Map<string, Promise<DemoSnapshot>>();
export function loadSnapshot(c: Company): Promise<DemoSnapshot> {
  let p = snaps.get(c.slug);
  if (!p) {
    p = getJson<DemoSnapshot>(c.file).catch((e) => { snaps.delete(c.slug); throw e; });
    snaps.set(c.slug, p);
  }
  return p;
}
