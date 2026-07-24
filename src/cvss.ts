/**
 * CVSS v3.1 Base Score calculator.
 *
 * Implements the Base metric equations from the official FIRST specification
 * (https://www.first.org/cvss/v3.1/specification-document). Only the Base group
 * is implemented here — Temporal and Environmental metrics are intentionally
 * out of scope for a first version (a good "next step" to extend yourself).
 *
 * The maths is deterministic and fully offline; there is no lookup service.
 */

/** Metric-value weight tables, straight from the specification. */
const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
// Privileges Required is scope-dependent: the weight changes when Scope = Changed.
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };

export interface CvssMetrics {
  AV: keyof typeof AV;
  AC: keyof typeof AC;
  PR: "N" | "L" | "H";
  UI: keyof typeof UI;
  S: "U" | "C";
  C: keyof typeof CIA;
  I: keyof typeof CIA;
  A: keyof typeof CIA;
}

/**
 * The specification's "Roundup" function: round *up* to one decimal place, but
 * using an integer-based method to avoid binary floating-point drift (e.g. so
 * that 4.02 does not sneak up to 4.1). Do not replace with Math.ceil(x*10)/10.
 */
export function roundup(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/** Parse a CVSS v3.1 vector string into its Base metrics. Throws on malformed input. */
export function parseVector(vector: string): CvssMetrics {
  const parts = vector.trim().split("/");
  const map: Record<string, string> = {};
  for (const part of parts) {
    const [key, value] = part.split(":");
    if (key && value) map[key] = value;
  }
  // "CVSS" prefix is optional in what we accept, but the eight Base metrics are not.
  const required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;
  for (const key of required) {
    if (!(key in map)) {
      throw new Error(`CVSS vector missing required metric "${key}": ${vector}`);
    }
  }
  return {
    AV: map.AV as CvssMetrics["AV"],
    AC: map.AC as CvssMetrics["AC"],
    PR: map.PR as CvssMetrics["PR"],
    UI: map.UI as CvssMetrics["UI"],
    S: map.S as CvssMetrics["S"],
    C: map.C as CvssMetrics["C"],
    I: map.I as CvssMetrics["I"],
    A: map.A as CvssMetrics["A"],
  };
}

/** Compute the CVSS v3.1 Base Score (0.0 - 10.0) from parsed metrics. */
export function baseScore(m: CvssMetrics): number {
  const scopeChanged = m.S === "C";
  const prTable = scopeChanged ? PR_CHANGED : PR_UNCHANGED;

  const av = AV[m.AV];
  const ac = AC[m.AC];
  const pr = prTable[m.PR];
  const ui = UI[m.UI];
  const c = CIA[m.C];
  const i = CIA[m.I];
  const a = CIA[m.A];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) {
    throw new Error("CVSS vector contains an invalid metric value");
  }

  // Impact Sub-Score.
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;

  const exploitability = 8.22 * av! * ac! * pr! * ui!;

  if (impact <= 0) return 0;

  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  return roundup(raw);
}

/** Convenience: score directly from a vector string. */
export function scoreFromVector(vector: string): number {
  return baseScore(parseVector(vector));
}
