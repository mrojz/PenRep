// CVSS v3.1 base score — mirrors backend/app/cvss.py (the backend value is authoritative).
import type { Severity } from "./types";

export const CVSS_METRICS = [
  { key: "AV", name: "Attack Vector", options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
  { key: "AC", name: "Attack Complexity", options: [["L", "Low"], ["H", "High"]] },
  { key: "PR", name: "Privileges Required", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "UI", name: "User Interaction", options: [["N", "None"], ["R", "Required"]] },
  { key: "S", name: "Scope", options: [["U", "Unchanged"], ["C", "Changed"]] },
  { key: "C", name: "Confidentiality", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "I", name: "Integrity", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "A", name: "Availability", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
] as const;

export type CvssMetrics = Record<string, string>;

const W: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};
const PR: Record<string, Record<string, number>> = {
  U: { N: 0.85, L: 0.62, H: 0.27 },
  C: { N: 0.85, L: 0.68, H: 0.5 },
};

function roundup(value: number): number {
  const i = Math.round(value * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function parseVector(vector: string | null | undefined): CvssMetrics | null {
  if (!vector) return null;
  const parts = vector.trim().split("/");
  if (parts[0] !== "CVSS:3.1" && parts[0] !== "CVSS:3.0") return null;
  const m: CvssMetrics = {};
  for (const p of parts.slice(1)) {
    const [k, v] = p.split(":");
    m[k] = v;
  }
  for (const metric of CVSS_METRICS) {
    if (!metric.options.some(([v]) => v === m[metric.key])) return null;
  }
  return m;
}

export function buildVector(m: CvssMetrics): string {
  return "CVSS:3.1/" + CVSS_METRICS.map((x) => `${x.key}:${m[x.key]}`).join("/");
}

export function cvssScore(m: CvssMetrics): number {
  const changed = m.S === "C";
  const iss = 1 - (1 - W.C[m.C]) * (1 - W.I[m.I]) * (1 - W.A[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR[m.S][m.PR] * W.UI[m.UI];
  if (impact <= 0) return 0;
  return roundup(Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10));
}

export function severityForScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score >= 0.1) return "low";
  return "info";
}

export const DEFAULT_CVSS: CvssMetrics = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N" };
