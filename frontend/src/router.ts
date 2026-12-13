import { useEffect, useState } from "react";

// Minimal history-API router: no dependency. The static demo on GitHub Pages can't serve deep links, so it turns on hash mode
// (#185): its routes sit in the hash (#/c/kestrel) and the query string still keeps the open view of a scan (?tab=, ?sec=).
const listeners = new Set<() => void>();
let hashMode = false;
export function enableHashRoutes(): void { hashMode = true; }
const here = (): string => (hashMode ? window.location.hash.replace(/^#/, "").split("?")[0] || "/" : window.location.pathname);
/** The href for a route: the route itself, or "#" + route in hash mode. */
export const hrefFor = (to: string): string => (hashMode ? `#${to}` : to);

export function navigate(to: string) {
  if (hashMode) {
    if (to !== here()) window.history.pushState({}, "", `${window.location.pathname}#${to}`);   // a new route starts from its default view
  } else if (to !== window.location.pathname) window.history.pushState({}, "", to);
  listeners.forEach((l) => l());
}

window.addEventListener("popstate", () => listeners.forEach((l) => l()));
window.addEventListener("hashchange", () => listeners.forEach((l) => l()));

export function usePath(): string {
  const [path, setPath] = useState(here);
  useEffect(() => {
    const l = () => setPath(here());
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  }, []);
  return path;
}

export function match(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split("/").filter(Boolean);
  const s = path.split("/").filter(Boolean);
  if (p.length !== s.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    if (p[i].startsWith(":")) params[p[i].slice(1)] = decodeURIComponent(s[i]);
    else if (p[i] !== s[i]) return null;
  }
  return params;
}
