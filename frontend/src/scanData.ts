// Scan results data: one cached request per scan resource, shared by every tab and drawer that shows it.
//
//   const assets = useScan(scanId, "/assets", (r: { assets: Asset[] }) => r.assets, []);
//   assets.data   -> undefined while loading, the selected value once loaded, the fallback if it failed
//   assets.error  -> the ApiError when the request failed
//
// Requests go through api(), so a demo snapshot answers them the same way the server does. After a write
// that changes results (triage, finding status), call invalidateScan(scanId) and every mounted reader
// refetches; unmounted ones fetch fresh on next use.
import { useCallback, useSyncExternalStore } from "react";
import { api } from "./api";

interface Entry {
  data?: unknown;
  error?: unknown;
  version: number;
  inflight?: Promise<void>;
  subs: Set<() => void>;
}

const cache = new Map<string, Entry>();
let fetcher: (path: string) => Promise<unknown> = (path) => api(path);
const url = (scanId: string, sub: string) => `/api/scans/${scanId}${sub}`;

function entry(key: string): Entry {
  let e = cache.get(key);
  if (!e) cache.set(key, (e = { version: 0, subs: new Set() }));
  return e;
}

function load(key: string, e: Entry): void {
  if (e.inflight) return;
  e.inflight = fetcher(key)
    .then(
      (d) => { e.data = d; e.error = undefined; },
      (err) => { e.data = undefined; e.error = err; },
    )
    .finally(() => {
      e.inflight = undefined;
      e.version++;
      e.subs.forEach((f) => f());
    });
}

/** Fetch (once) and cache a scan resource; returns its promise for non-React callers and tests. */
export function fetchScan<T>(scanId: string, sub: string): Promise<T> {
  const key = url(scanId, sub);
  const e = entry(key);
  if (e.version > 0 && !e.inflight) return e.error ? Promise.reject(e.error) : Promise.resolve(e.data as T);
  load(key, e);
  return e.inflight!.then(() => (e.error ? Promise.reject(e.error) : (e.data as T)));
}

/** Drop a scan's cached resources (all of them, or those whose path starts with one of `subs`); mounted readers refetch. */
export function invalidateScan(scanId: string, subs?: string[]): void {
  const prefix = url(scanId, "");
  for (const [key, e] of cache) {
    if (!key.startsWith(prefix)) continue;
    const sub = key.slice(prefix.length);
    if (subs && !subs.some((s) => sub === s || sub.startsWith(s + "?") || sub.startsWith(s + "/"))) continue;
    if (e.subs.size) {
      load(key, e);
    } else {
      cache.delete(key);
    }
  }
}

/** Test hook: empty the cache and, optionally, answer requests with `f` instead of api(). */
export function _resetScanCache(f?: (path: string) => Promise<unknown>): void {
  cache.clear();
  fetcher = f ?? ((path) => api(path));
}

export function useScan<R, T = R>(scanId: string, sub: string, select?: (r: R) => T, fallback?: T): { data: T | undefined; error: unknown; reload: () => void } {
  const key = url(scanId, sub);
  const subscribe = useCallback(
    (f: () => void) => {
      const e = entry(key);
      e.subs.add(f);
      if (e.version === 0) load(key, e);
      return () => { e.subs.delete(f); };
    },
    [key],
  );
  const version = useSyncExternalStore(subscribe, () => entry(key).version);
  const e = entry(key);
  void version;
  const raw = e.data as R | undefined;
  return {
    data: raw !== undefined ? (select ? select(raw) : (raw as unknown as T)) : e.error !== undefined ? fallback : undefined,
    error: e.error,
    reload: () => invalidateScan(scanId, [sub]),
  };
}
