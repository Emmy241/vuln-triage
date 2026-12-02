/**
 * Core domain types for the triage pipeline.
 *
 * A `Finding` is a raw security issue from some source (a scanner, a bug-bounty
 * report, `npm audit`, etc.). A `TriagedFinding` is what the pipeline produces:
 * the original finding enriched with a normalised CVSS score, a severity band,
 * a remediation SLA, and a deterministic fingerprint used for deduplication.
 */

import { z } from "zod";

/** Severity bands, aligned with the CVSS v3.1 qualitative scale. */
export type Severity = "none" | "low" | "medium" | "high" | "critical";

/**
 * Zod schema for an incoming finding. Validating input at the boundary is a
 * security control in itself (it is the "never trust input" principle applied
 * to our own API), so every finding that enters the pipeline is parsed here.
 */
export const FindingSchema = z.object({
  /** Stable identifier from the source system, if any (e.g. a CVE or report ID). */
  id: z.string().min(1).optional(),
  /** Short human-readable title. */
  title: z.string().min(1),
  /** The affected package, service, host, or asset. */
  asset: z.string().min(1),
  /** Optional free-text detail. */
  description: z.string().optional(),
  /**
   * Either a full CVSS v3.1 vector string (preferred), e.g.
   * "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", or a raw base score 0-10.
   * If both are absent the finding is treated as unscored (severity "none").
   */
  cvssVector: z.string().optional(),
  cvssScore: z.number().min(0).max(10).optional(),
  /** Where the finding came from, e.g. "npm-audit", "hackerone", "burp". */
  source: z.string().default("manual"),
});

export type Finding = z.infer<typeof FindingSchema>;

/** A finding after scoring, banding and fingerprinting. */
export interface TriagedFinding extends Finding {
  /** Normalised CVSS v3.1 base score, 0-10. */
  score: number;
  /** Qualitative band derived from `score`. */
  severity: Severity;
  /** Target remediation window in days, derived from severity. */
  remediationSlaDays: number;
  /** Deterministic hash of (asset + title) used to collapse duplicates. */
  fingerprint: string;
  /** Why the supplied CVSS vector could not be scored, if it could not. */
  scoringError?: string;
  /**
   * True when the finding claimed a CVSS vector that could not be scored and
   * no numeric fallback was given. Such findings are NOT silently treated as
   * harmless: they fail the CI gate until a human fixes or reviews them.
   */
  needsReview: boolean;
}

/** Summary counts returned alongside a triaged batch. */
export interface TriageSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  /** Highest score present in the batch (useful as a CI gate threshold). */
  maxScore: number;
  /** Findings whose score could not be determined and need human review. */
  needsReview: number;
}

export interface TriageResult {
  findings: TriagedFinding[];
  summary: TriageSummary;
}
