// The open view of a scan, kept in the URL so a reload, Back/Forward or a copied link lands on the same place (#106, #181):
// which Results tab, its filters, and (Rail, Sidebar and Chapters layouts) which Overview section. The sidebar and Results both
// use it, so it sits outside pages/ and components/.
import { createContext, useEffect, useState, useSyncExternalStore } from "react";
import type { ResultsTab } from "./api";
import { getPrefs } from "./designs";

const TABS: { key: ResultsTab; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "ai", label: "AI" },
  { key: "changes", label: "Changes" },
  { key: "assets", label: "Hosts" },
  { key: "host", label: "Host" },
  { key: "ips", label: "IPs" },
  { key: "dns", label: "DNS" },
  { key: "risk", label: "Dashboard" },
  { key: "paths", label: "Attack paths" },
  { key: "findings", label: "Findings" },
  { key: "finding", label: "Finding" },
  { key: "dashboard", label: "Dashboard" },
  { key: "triage", label: "Host decisions" },
  { key: "files", label: "Files" },
  { key: "reports", label: "Reports" },
];

export const tabLabel = (k: ResultsTab): string => TABS.find((t) => t.key === k)?.label ?? k;

// #106: the Results tab and its filters live in the query string (?tab=triage&decision=undecided), so a reload,
// Back/Forward or a copied link keeps the view. "true" stands for a boolean filter (an on chip).
export type View = { tab: ResultsTab; filter: Record<string, string | boolean>; sec?: OvSec };

// #181: the Overview split into sections (Rail, Sidebar and Chapters layouts). The sidebar lists them and the URL keeps
// the open one (?sec=exposure), so a reload, Back or a copied link lands on the same section.
export const OV_SECTIONS = [
  { id: "posture", label: "Posture", sub: "Rating, worklist, key numbers", icon: "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6zM9 12l2 2 4-4" },
  { id: "exposure", label: "Exposure", sub: "Services, areas, surface map", icon: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" },
  { id: "threats", label: "Threats", sub: "Every type, how sure, ATT&CK", icon: "M12 3l9.5 17h-19zM12 10v4M12 17h.01" },
  { id: "change", label: "Change", sub: "What changed, trends", icon: "M3 17l6-6 4 4 8-9M15 6h6v6" },
  { id: "hygiene", label: "Hygiene", sub: "New hosts, coverage, email", icon: "M4 6h16M4 12h16M4 18h10M18 17l2 2 3-4" },
] as const;
export type OvSec = (typeof OV_SECTIONS)[number]["id"];
/** Whether the layout has a sidebar that drives the Overview sections. Off in Original and in the static demo. */
export const SectionsCtx = createContext(false);

export function readView(): View {
  const p = new URLSearchParams(window.location.search);
  const t = p.get("tab");
  const filter: Record<string, string | boolean> = {};
  p.forEach((v, k) => { if (k !== "tab" && k !== "sec") filter[k] = v === "true" ? true : v; });
  const sec = OV_SECTIONS.find((x) => x.id === p.get("sec"))?.id;
  return { tab: TABS.some((x) => x.key === t) ? (t as ResultsTab) : "overview", filter, ...(sec ? { sec } : {}) };
}

export function viewUrl(v: View): string {
  const p = new URLSearchParams();
  if (v.tab !== "overview") p.set("tab", v.tab);
  if (v.tab === "overview" && v.sec && v.sec !== "posture") p.set("sec", v.sec);
  for (const [k, val] of Object.entries(v.filter)) if (val !== false && val !== "") p.set(k, String(val));
  const s = p.toString();
  return window.location.pathname + (s ? `?${s}` : "") + window.location.hash;   // the hash is the static demo's route (#185)
}

/** The filter for a link that promises every finding: the new list opens on Needs you, so it has to ask for the whole one. */
export const everyFinding = (): View["filter"] => (getPrefs().work !== false ? { view: "all" } : {});

/** Where the new findings list was left to open a finding, so Back finds the same view and row. Kept for this visit only. */
export interface ListPlace { scanId: string; filter: View["filter"]; row: string; shown: number; y: number; opened: number; ids: number[] }
let left: ListPlace | null = null;
export const leaveList = (p: ListPlace): void => { left = p; };
export const listPlace = (scanId: string): ListPlace | null => (getPrefs().work !== false && left?.scanId === scanId ? left : null);
/** The filter for "Back to Findings": the list as it was left, if that is where this finding was opened. `ids` is what the list sent as previous and next,
 *  which in Everything is one finding per issue, so `opened` may not be among them. */
export const backToList = (scanId: string, id: number, sibs: number[]): View["filter"] => {
  const p = listPlace(scanId);
  return p && (p.opened === id || p.ids.includes(id)) && (sibs.length ? sibs.join() === p.ids.join() : p.ids.length === 1) ? p.filter : {};
};

// Whether a scan's Results are on screen, so the sidebar knows its section links have something to drive.
let resultsOpen = false;
const resultsListeners = new Set<() => void>();
export function setResultsOpen(v: boolean): void { resultsOpen = v; resultsListeners.forEach((l) => l()); }
export const useResultsOpen = (): boolean =>
  useSyncExternalStore((l) => { resultsListeners.add(l); return () => { resultsListeners.delete(l); }; }, () => resultsOpen);

/** Move to another view of the open scan from outside Results (the sidebar): push the URL, then tell Results and readers. */
export function pushView(v: View): void {
  const url = viewUrl(v);
  if (url !== window.location.pathname + window.location.search + window.location.hash) window.history.pushState({}, "", url);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

/** The open tab and Overview section, kept current as the URL changes (Back, links, the sidebar). */
export function useViewParams(path: string): { tab: ResultsTab; sec: OvSec } {
  const [v, setV] = useState(readView);
  useEffect(() => {
    const on = () => setV(readView());
    on();   // another page or scan
    window.addEventListener("popstate", on);
    window.addEventListener("asm-view", on);
    return () => { window.removeEventListener("popstate", on); window.removeEventListener("asm-view", on); };
  }, [path]);
  return { tab: v.tab, sec: v.sec ?? "posture" };
}

