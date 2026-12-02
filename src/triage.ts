/**
 * The triage pipeline: the heart of the tool.
 *
 * Given raw findings, it:
 *   1. Scores each one (prefer a CVSS vector; fall back to a raw score; else 0).
 *   2. Assigns a severity band and remediation SLA.
 *   3. Fingerprints each finding and collapses duplicates (keeping the worst).
 *   4. Sorts by risk, highest first.
 *   5. Produces a summary useful as a CI gate.
 */

import { createHash } from "node:crypto";
import type { Finding, TriagedFinding, TriageResult, Severity } from "./types.js";
import { scoreFromVector } from "./cvss.js";
import { bandFor, slaFor, SEVERITY_RANK } from "./severity.js";

/**
 * Resolve a single 0-10 score for a finding.
 * Precedence: explicit CVSS vector > explicit numeric score > 0 (unscored).
 * A malformed vector does not crash the batch — we fall back to any numeric
 * score, then to 0, so one bad record cannot deny-of-service the pipeline.
 */
export function resolveScore(finding: Finding): number {
  if (finding.cvssVector) {
    try {
      return scoreFromVector(finding.cvssVector);
    } catch {
      // fall through to numeric score
    }
  }
  if (typeof finding.cvssScore === "number") return finding.cvssScore;
  return 0;
}

/**
 * If the finding carries a CVSS vector that cannot be scored, return why.
 * Used to flag findings for review instead of quietly scoring them as 0.
 */
export function scoringError(finding: Finding): string | undefined {
  if (!finding.cvssVector) return undefined;
  try {
    scoreFromVector(finding.cvssVector);
    return undefined;
  } catch (err) {
    return (err as Error).message;
  }
}

/** Deterministic fingerprint from the identity of the issue (asset + title). */
export function fingerprint(finding: Finding): string {
  const basis = `${finding.asset.toLowerCase().trim()}::${finding.title.toLowerCase().trim()}`;
  return createHash("sha256").update(basis).digest("hex").slice(0, 16);
}

/** Enrich one finding into a TriagedFinding. */
export function enrich(finding: Finding): TriagedFinding {
  const score = resolveScore(finding);
  const severity = bandFor(score);
  const error = scoringError(finding);
  return {
    ...finding,
    score,
    severity,
    remediationSlaDays: slaFor(severity),
    fingerprint: fingerprint(finding),
    ...(error ? { scoringError: error } : {}),
    // Fail closed: a broken vector with no numeric fallback is unknown risk, not zero risk.
    needsReview: error !== undefined && typeof finding.cvssScore !== "number",
  };
}

/**
 * Collapse duplicates by fingerprint, keeping the highest-scoring instance.
 * De-duplication is what makes repeated scanner runs tolerable — without it,
 * the same issue floods the queue every scan.
 */
export function deduplicate(findings: TriagedFinding[]): TriagedFinding[] {
  const byFingerprint = new Map<string, TriagedFinding>();
  for (const f of findings) {
    const existing = byFingerprint.get(f.fingerprint);
    // Keep the worst instance; an unreviewable record must not be dropped in
    // favour of a duplicate that merely happens to have a score.
    if (
      !existing ||
      f.score > existing.score ||
      (f.needsReview && !existing.needsReview && f.score === existing.score)
    ) {
      byFingerprint.set(f.fingerprint, f);
    }
  }
  return [...byFingerprint.values()];
}

/**
 * Sort highest risk first: findings needing review (unknown risk) lead, then
 * by severity rank, then by numeric score.
 */
export function prioritise(findings: TriagedFinding[]): TriagedFinding[] {
  return [...findings].sort((a, b) => {
    if (a.needsReview !== b.needsReview) return a.needsReview ? -1 : 1;
    const rank = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    return rank !== 0 ? rank : b.score - a.score;
  });
}

/** Run the full pipeline and produce findings + summary. */
export function triage(findings: Finding[]): TriageResult {
  const enriched = findings.map(enrich);
  const deduped = deduplicate(enriched);
  const ordered = prioritise(deduped);

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    none: 0,
  };
  let maxScore = 0;
  let needsReview = 0;
  for (const f of ordered) {
    bySeverity[f.severity] += 1;
    if (f.score > maxScore) maxScore = f.score;
    if (f.needsReview) needsReview += 1;
  }

  return {
    findings: ordered,
    summary: { total: ordered.length, bySeverity, maxScore, needsReview },
  };
}
