import type { RiskWeights } from "./api";

/** The documented default weights (#30). Must equal backend risk.DEFAULT_WEIGHTS: test_risk_weights.py pins it. */
export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  severity: { critical: 40, high: 30, medium: 18, low: 8, info: 2 },
  exploit: { act_now: 30, verify: 12 },
  exposure: { takeover: 10, risky_port: 8, agent: 6, live: 5, no_tls: 4, cap: 22 },
  criticality: { crown_jewel: 1.3, low: 0.6 },
  age: { days: 30, points: 5 },
};

type Table = keyof RiskWeights;
export interface WeightField { table: Table; key: string; label: string; min: number; max: number; step: number }

const pts = (table: Table, key: string, label: string): WeightField => ({ table, key, label, min: 0, max: 100, step: 1 });

/** One row per table, in the order the Settings card shows them. */
export const RISK_WEIGHT_ROWS: { title: string; fields: WeightField[] }[] = [
  { title: "Severity points", fields: [
    pts("severity", "critical", "Critical"), pts("severity", "high", "High"), pts("severity", "medium", "Medium"),
    pts("severity", "low", "Low"), pts("severity", "info", "Info"),
  ] },
  { title: "Exploitability points", fields: [pts("exploit", "act_now", "Act now"), pts("exploit", "verify", "Verify")] },
  { title: "Exposure points", fields: [
    pts("exposure", "takeover", "Takeover-prone"), pts("exposure", "risky_port", "Risky open port"),
    pts("exposure", "agent", "Agent/MCP surface"), pts("exposure", "live", "Internet-facing"),
    pts("exposure", "no_tls", "No TLS"), pts("exposure", "cap", "Exposure cap"),
  ] },
  { title: "Asset criticality (multiplier; standard is 1.0)", fields: [
    { table: "criticality", key: "crown_jewel", label: "Crown jewel", min: 0, max: 2, step: 0.1 },
    { table: "criticality", key: "low", label: "Low value", min: 0, max: 2, step: 0.1 },
  ] },
  { title: "Age", fields: [
    { table: "age", key: "days", label: "Open at least (days)", min: 1, max: 3650, step: 1 },
    pts("age", "points", "Points added"),
  ] },
];

export function weightOf(w: RiskWeights, f: WeightField): number {
  return (w[f.table] as Record<string, number>)[f.key];
}

/** Set one weight, leaving the rest untouched. */
export function withWeight(w: RiskWeights, f: WeightField, value: number): RiskWeights {
  return { ...w, [f.table]: { ...w[f.table], [f.key]: value } };
}
