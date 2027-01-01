// The stage registry (GET /api/stages): every fact about a pipeline stage and the tools it records findings
// under, owned by the backend (asm/stages.py). The UI keeps no copy of its own: labels, which run options
// belong to a stage, and which switch makes a stage send active traffic all come from here.
import { useSyncExternalStore } from "react";
import { api } from "./api";

export interface StageDefInfo {
  key: string;
  title: string;
  traffic: "none" | "dns" | "light" | "active";
  description: string;
  default: boolean;
  service: string;
  deps: string[];
  /** Run options that belong to this stage (editable on a finished scan before a re-run). */
  switches: string[];
  /** The switch that turns this light/dns stage into active traffic ("" when none). */
  active_switch: string;
  tools: Record<string, string>;
  folder: string;
  coverage: [string, string, string] | null;
}
export interface StageRegistry {
  stages: StageDefInfo[];
  tools: Record<string, { label: string; stage: string; folder: string }>;
}

/** What a stage without a full result means for the scan: the Run step and the Overview's coverage card say it in the same words. */
export const BROKE_OFF = "These broke off. Their results may be missing or incomplete, so nothing found is not the same as clean.";
export const NO_RESULT = "They have no result, which is not the same as a clean one.";

let registry: StageRegistry | null = null;
let loading: Promise<void> | null = null;
const listeners = new Set<() => void>();

function load(): void {
  if (registry || loading) return;
  loading = api<StageRegistry>("/api/stages")
    .then((r) => {
      registry = r;
      listeners.forEach((l) => l());
    })
    .catch(() => {
      loading = null; // try again on the next subscriber
    });
}

function subscribe(l: () => void): () => void {
  listeners.add(l);
  load();
  return () => listeners.delete(l);
}

/** The registry, or null until it has loaded (components re-render when it arrives). */
export function useStages(): StageRegistry | null {
  return useSyncExternalStore(subscribe, () => registry, () => registry);
}

/** Display label for a finding's source tool. */
export function toolLabel(t: string, reg: StageRegistry | null = registry): string {
  const hit = reg?.tools[t];
  if (hit) return hit.label;
  if (t.startsWith("bbot:")) return `BBOT (${t.slice(5)})`;
  return t;
}

export function stageInfo(key: string, reg: StageRegistry | null = registry): StageDefInfo | undefined {
  return reg?.stages.find((s) => s.key === key);
}

/** Test hook: install a registry without fetching. */
export function _setRegistry(r: StageRegistry | null): void {
  registry = r;
  loading = null;
  listeners.forEach((l) => l());
}
