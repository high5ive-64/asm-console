// The snapshot adapter: answers API requests from a frozen, sample scan snapshot (the public demo and the
// in-app Demo tab). It sits behind api(), so pages never ask "is this the demo?": they make the same requests
// and get either the snapshot's answer or an ApiError, exactly as a live server would answer.
//
// The paths it serves are listed once, in demo_paths.json, which the exporter also reads. Anything else
// fails loudly (404 naming the path) instead of quietly rendering an empty page.
import PATHS from "./demo_paths.json";

export const DEMO_ID = "demo";

export interface DemoSnapshot {
  scanId: string;
  meta: Record<string, unknown>;
  endpoints: Record<string, unknown>;
  stages?: unknown;
  /** When the snapshot was exported (ISO). The demo moves every date by the time since, see `ageless`. */
  exported_at?: string;
}

// YYYY-MM-DD with a real month and day. CVE ids (CVE-2024-21762) never match: no two-digit month follows the year.
const ISO_DATE = /(?<!\d)\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?!\d)/g;
const DAY = 86_400_000;

/**
 * The snapshot with every date moved forward by whole days, so "today" is the day it was exported (#103).
 * The demo then tells the same story whenever it is viewed: a certificate 17 days from expiry stays 17 days
 * from expiry, and an overdue SLA stays exactly as overdue. Times of day are left alone.
 */
export function shiftDates<T>(data: T, exportedAt: string | undefined, now = new Date()): T {
  if (!exportedAt) return data;
  const days = Math.round((Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) - Date.parse(exportedAt.slice(0, 10))) / DAY);
  if (!days) return data;
  const move = (s: string) => s.replace(ISO_DATE, (d) => new Date(Date.parse(d) + days * DAY).toISOString().slice(0, 10));
  const walk = (o: unknown): unknown =>
    typeof o === "string" ? move(o)
      : Array.isArray(o) ? o.map(walk)
      : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, walk(v)]))
      : o;
  return walk(data) as T;
}

export const ageless = <T extends DemoSnapshot>(snap: T, now = new Date()): T => shiftDates(snap, snap.exported_at, now);

/** What this data source can do beyond reading results. A live server can do all of it. */
export interface Capabilities {
  /** Browse and open raw run-folder files (screenshots, tool output). */
  files: boolean;
  /** Build report PDFs and share packs. */
  reports: boolean;
  /** Ask the AI to write something new (summaries, explainers). */
  generate: boolean;
}
export const LIVE: Capabilities = { files: true, reports: true, generate: true };
export const SNAPSHOT: Capabilities = { files: false, reports: false, generate: false };

export class DemoRefusal extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const NOT_IN_DEMO = "Not available in the demo";

/** Every snapshot key shape the adapter accepts, as regexes over the part after /api/scans/demo. */
const SHAPES: RegExp[] = [
  ...PATHS.scan,
  ...PATHS.per_asset,
  ...PATHS.per_finding,
  ...PATHS.per_report_kind,
].map((p) => new RegExp("^" + p.replace(/[?]/g, "\\?").replace(/\{host\}/g, "[^&]+").replace(/\{id\}/g, "\\d+").replace(/\{kind\}/g, "[a-z-]+") + "$"));

export function isServedPath(key: string): boolean {
  return SHAPES.some((r) => r.test(key));
}

/**
 * The snapshot's answer to a request, `undefined` when the request isn't the adapter's to answer (a real
 * scan id while the in-app Demo tab is open), or a thrown DemoRefusal.
 */
export function resolveDemo(snap: DemoSnapshot, path: string, method: string, standalone: boolean): unknown {
  const base = `/api/scans/${DEMO_ID}`;
  const ours = path === base || path.startsWith(base + "/") || path.startsWith(base + "?");
  if (!ours) {
    if (path === "/api/stages" && snap.stages) return snap.stages;
    if (!standalone) return undefined; // in-app Demo tab: the real server answers everything else
    if (path === "/api/auth/status") return { authenticated: true, csrf: null };
    if (path === "/api/health") return { ok: true };
    if (path === "/api/about") return {};
    if (path === "/api/ai/config") return { configured: true, base_url: "", has_key: false, model: "qwen2.5-coder-14b", provider_id: null, autorun: false, advanced: false };
    throw new DemoRefusal(404, `${NOT_IN_DEMO}: ${path}`);
  }
  if (method !== "GET") throw new DemoRefusal(405, "The demo is read-only");
  const key = path.slice(base.length); // "", "/overview", "/endpoints?host=asset-03", "/findings/12"
  if (key === "") return snap.meta;
  if (key.startsWith("/ai-export")) {
    const q = new URLSearchParams(key.includes("?") ? key.slice(key.indexOf("?") + 1) : "");
    const fmt = q.get("format") === "json" ? "json" : "md";
    const detail = q.get("detail") === "core" ? "core" : "full";
    const withPre = (q.get("preamble") ?? "1") !== "0";
    const body = (snap.endpoints[`/ai-export:${detail}:${fmt}`] as string) || "";
    const pre = withPre ? ((snap.endpoints["/ai-export:preamble"] as string) || "") : "";
    const content = pre + body;
    return { content, format: fmt, bytes: new TextEncoder().encode(content).length };
  }
  if (key.startsWith("/search")) return { q: "", hosts: [], ips: [], findings: [] }; // search needs the server
  const hit = snap.endpoints[key];
  if (hit !== undefined) return hit;
  if (key.startsWith("/files") || key.startsWith("/report?") || key.startsWith("/report/")) throw new DemoRefusal(501, NOT_IN_DEMO);
  if (isServedPath(key)) throw new DemoRefusal(404, `Missing from the demo snapshot: ${key} (re-export it)`);
  throw new DemoRefusal(404, `The demo snapshot doesn't serve ${key}: add it to demo_paths.json and re-export`);
}
