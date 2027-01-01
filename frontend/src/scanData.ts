// Scan results data: one cached request per scan resource, shared by every tab and drawer that shows it.
//
//   const assets = useScan(scanId, "/assets", (r: { assets: Asset[] }) => r.assets, []);
//   assets.data   -> undefined while loading, the selected value once loaded, the fallback if it failed
//   assets.error  -> the ApiError when the request failed
//   assets.refreshing -> what is shown is the old answer, and a new one is on its way: show no number that could be out of date
//
// Requests go through api(), so a demo snapshot answers them the same way the server does. After a write
// that changes results (triage, finding status), call invalidateScan(scanId) and every mounted reader
// refetches; unmounted ones fetch fresh on next use. Reading again with nothing written is refreshScan().
import { useCallback, useSyncExternalStore } from "react";
import { api } from "./api";

interface Entry {
  data?: unknown;
  error?: unknown;
  version: number;
  inflight?: Promise<void>;
  stale?: boolean;   // written to since the request under way was sent: its answer doesn't count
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
  const ask = (): Promise<void> => {
    e.stale = false;
    const answer = (data: unknown, error: unknown) => {
      if (e.stale) return ask();
      e.data = data;
      e.error = error;
    };
    return fetcher(key).then((d) => answer(d, undefined), (err) => answer(undefined, err));
  };
  e.inflight = ask().finally(() => {
    e.inflight = undefined;
    e.version++;
    e.subs.forEach((f) => f());
  });
  if (e.version > 0) e.subs.forEach((f) => f());   // refreshing
}

/** Fetch (once) and cache a scan resource; returns its promise for non-React callers and tests. */
export function fetchScan<T>(scanId: string, sub: string): Promise<T> {
  const key = url(scanId, sub);
  const e = entry(key);
  if (e.version > 0 && !e.inflight) return e.error ? Promise.reject(e.error) : Promise.resolve(e.data as T);
  load(key, e);
  return e.inflight!.then(() => (e.error ? Promise.reject(e.error) : (e.data as T)));
}

/** After a write: drop a scan's cached resources (all of them, or those whose path starts with one of `subs`); mounted readers refetch. */
export const invalidateScan = (scanId: string, subs?: string[]): void => drop(scanId, subs, true);
/** The same with nothing written here: a request already under way is as good as a new one. */
export const refreshScan = (scanId: string, subs?: string[]): void => drop(scanId, subs, false);

function drop(scanId: string, subs: string[] | undefined, written: boolean): void {
  const prefix = url(scanId, "");
  for (const [key, e] of cache) {
    if (!key.startsWith(prefix)) continue;
    const sub = key.slice(prefix.length);
    if (subs && !subs.some((s) => sub === s || sub.startsWith(s + "?") || sub.startsWith(s + "/"))) continue;
    if (e.subs.size) {
      if (written) e.stale = true;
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

/** Read a resource and hear when it changes, or starts to refresh; the first reader fetches it. */
export function watchScan(scanId: string, sub: string, f: () => void): { now: () => { data: unknown; error: unknown; refreshing: boolean }; stop: () => void } {
  const key = url(scanId, sub), e = entry(key);
  e.subs.add(f);
  if (e.version === 0) load(key, e);
  return { now: () => read(key), stop: () => { e.subs.delete(f); } };
}
function read(key: string) {
  const e = entry(key);
  return { data: e.data, error: e.error, refreshing: e.version > 0 && !!e.inflight };
}

export function useScan<R, T = R>(scanId: string, sub: string, select?: (r: R) => T, fallback?: T): { data: T | undefined; error: unknown; refreshing: boolean; reload: () => void } {
  const key = url(scanId, sub);
  const subscribe = useCallback((f: () => void) => watchScan(scanId, sub, f).stop, [scanId, sub]);
  useSyncExternalStore(subscribe, () => entry(key).version + (read(key).refreshing ? 0.5 : 0));
  const e = read(key);
  const raw = e.data as R | undefined;
  return {
    data: raw !== undefined ? (select ? select(raw) : (raw as unknown as T)) : e.error !== undefined ? fallback : undefined,
    error: e.error,
    refreshing: e.refreshing,
    reload: () => refreshScan(scanId, [sub]),
  };
}
