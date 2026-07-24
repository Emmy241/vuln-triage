/**
 * Maps a CVSS base score to a qualitative severity band and a remediation SLA.
 *
 * The band thresholds are the CVSS v3.1 qualitative scale. The SLA windows are
 * an example policy (loosely modelled on common vulnerability-management
 * programmes) — they are the kind of thing a real security team tunes, so they
 * live here as a single, obvious place to change.
 */

import type { Severity } from "./types.js";

/** CVSS v3.1 qualitative severity rating scale. */
export function bandFor(score: number): Severity {
  if (score <= 0) return "none";
  if (score < 4.0) return "low";
  if (score < 7.0) return "medium";
  if (score < 9.0) return "high";
  return "critical";
}

/** Example remediation SLA (in days) per band. Adjust to your programme's policy. */
const SLA_DAYS: Record<Severity, number> = {
  critical: 7,
  high: 30,
  medium: 90,
  low: 180,
  none: 365,
};

export function slaFor(severity: Severity): number {
  return SLA_DAYS[severity];
}

/** Ordering used when sorting findings by risk (highest first). */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 0,
};
