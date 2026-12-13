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
const getJson = <T>(file: string): Promise<T> =>
  fetch(assetUrl(file)).then((r) => (r.ok ? (r.json() as Promise<T>) : Promise.reject(new Error(`${file}: ${r.status}`))));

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
