/**
 * The triage pipeline: the heart of the tool.
 *
 * Given raw findings (and, optionally, exploit intel), it:
 *   1. Scores each one (prefer a CVSS vector; fall back to a raw score; else 0).
 *   2. Assigns a severity band and remediation SLA.
 *   3. Attaches exploit intel: CISA KEV listing and EPSS probability.
 *   4. Assigns a priority (P1-P4) that weighs real-world exploitation above
 *      theoretical severity, and tightens the SLA to match.
 *   5. Fingerprints each finding and collapses duplicates (keeping the worst).
 *   6. Sorts by risk, highest first, and produces a summary for the CI gate.
 */

import { createHash } from "node:crypto";
import type {
  Finding,
  TriagedFinding,
  TriageResult,
  Severity,
  Priority,
  KevMatch,
  EpssMatch,
} from "./types.js";
import { scoreFromVector } from "./cvss.js";
import { bandFor, slaFor, SEVERITY_RANK } from "./severity.js";
import { normaliseCve, type ThreatIntel } from "./intel.js";

/** Default EPSS probability at/above which a finding is treated as likely to be exploited. */
export const DEFAULT_EPSS_THRESHOLD = 0.1;

/** SLA ceilings (days) applied when exploit intel raises urgency. */
const KEV_SLA_DAYS = 7;
const LIKELY_EXPLOITED_SLA_DAYS = 30;

export interface TriageOptions {
  intel?: ThreatIntel;
  /** EPSS probability (0-1) at/above which a finding becomes P2. */
  epssThreshold?: number;
}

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

const CVE_IN_TEXT = /CVE-\d{4}-\d{4,}/gi;

/** Collect CVE ids from the explicit `cves` list, the `id`, the title and the description. */
export function extractCves(finding: Finding): string[] {
  const found = new Set<string>();
  const add = (v: string) => {
    const c = normaliseCve(v);
    if (c) found.add(c);
  };
  for (const c of finding.cves ?? []) add(c);
  for (const text of [finding.id, finding.title, finding.description]) {
    for (const m of text?.match(CVE_IN_TEXT) ?? []) add(m);
  }
  return [...found].sort();
}

function kevFor(cves: string[], intel?: ThreatIntel): KevMatch | undefined {
  if (!intel) return undefined;
  // Prefer a ransomware-linked listing, then the earliest-listed.
  let best: KevMatch | undefined;
  for (const cve of cves) {
    const e = intel.kev.get(cve);
    if (!e) continue;
    const m: KevMatch = {
      cve,
      dateAdded: e.dateAdded,
      ...(e.dueDate ? { dueDate: e.dueDate } : {}),
      ransomware: e.ransomware,
    };
    if (
      !best ||
      (m.ransomware && !best.ransomware) ||
      (m.ransomware === best.ransomware && m.dateAdded < best.dateAdded)
    ) {
      best = m;
    }
  }
  return best;
}

function epssFor(cves: string[], intel?: ThreatIntel): EpssMatch | undefined {
  if (!intel) return undefined;
  let best: EpssMatch | undefined;
  for (const cve of cves) {
    const e = intel.epss.get(cve);
    if (e && (!best || e.epss > best.score)) {
      best = { cve, score: e.epss, percentile: e.percentile };
    }
  }
  return best;
}

/** Combine severity and exploit intel into a remediation priority. */
export function priorityFor(
  severity: Severity,
  kev: KevMatch | undefined,
  epss: EpssMatch | undefined,
  epssThreshold = DEFAULT_EPSS_THRESHOLD,
): Priority {
  if (kev) return "P1";
  if ((epss && epss.score >= epssThreshold) || severity === "critical") return "P2";
  if (severity === "high") return "P3";
  return "P4";
}

/** Enrich one finding into a TriagedFinding. */
export function enrich(finding: Finding, opts: TriageOptions = {}): TriagedFinding {
  const score = resolveScore(finding);
  const severity = bandFor(score);
  const error = scoringError(finding);
  const cveIds = extractCves(finding);
  const kev = kevFor(cveIds, opts.intel);
  const epss = epssFor(cveIds, opts.intel);
  const threshold = opts.epssThreshold ?? DEFAULT_EPSS_THRESHOLD;
  const priority = priorityFor(severity, kev, epss, threshold);

  // Exploitation shortens the clock: never longer than the band SLA, but
  // KEV-listed issues get at most a week and likely-exploited ones a month.
  let sla = slaFor(severity);
  if (kev) sla = Math.min(sla, KEV_SLA_DAYS);
  else if (epss && epss.score >= threshold) sla = Math.min(sla, LIKELY_EXPLOITED_SLA_DAYS);

  return {
    ...finding,
    score,
    severity,
    remediationSlaDays: sla,
    fingerprint: fingerprint(finding),
    ...(error ? { scoringError: error } : {}),
    // Fail closed: a broken vector with no numeric fallback is unknown risk, not zero risk.
    needsReview: error !== undefined && typeof finding.cvssScore !== "number",
    cveIds,
    ...(kev ? { kev } : {}),
    ...(epss ? { epss } : {}),
    priority,
  };
}

const PRIORITY_RANK: Record<Priority, number> = { P1: 4, P2: 3, P3: 2, P4: 1 };

/**
 * Risk ordering, highest first (negative when `a` is riskier):
 * needs-review (unknown risk) > priority > EPSS > severity > CVSS score.
 */
export function compareRisk(a: TriagedFinding, b: TriagedFinding): number {
  if (a.needsReview !== b.needsReview) return a.needsReview ? -1 : 1;
  const p = PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority];
  if (p !== 0) return p;
  const e = (b.epss?.score ?? -1) - (a.epss?.score ?? -1);
  if (e !== 0) return e;
  const rank = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  return rank !== 0 ? rank : b.score - a.score;
}

/**
 * Collapse duplicates by fingerprint, keeping the riskiest instance.
 * De-duplication is what makes repeated scanner runs tolerable — without it,
 * the same issue floods the queue every scan.
 */
export function deduplicate(findings: TriagedFinding[]): TriagedFinding[] {
  const byFingerprint = new Map<string, TriagedFinding>();
  for (const f of findings) {
    const existing = byFingerprint.get(f.fingerprint);
    if (!existing || compareRisk(f, existing) < 0) {
      byFingerprint.set(f.fingerprint, f);
    }
  }
  return [...byFingerprint.values()];
}

/** Sort highest risk first (see `compareRisk`). */
export function prioritise(findings: TriagedFinding[]): TriagedFinding[] {
  return [...findings].sort(compareRisk);
}

/** Every CVE referenced by a batch — used to fetch only the EPSS scores we need. */
export function collectCves(findings: Finding[]): string[] {
  return [...new Set(findings.flatMap(extractCves))].sort();
}

/** Run the full pipeline and produce findings + summary. */
export function triage(findings: Finding[], opts: TriageOptions = {}): TriageResult {
  const enriched = findings.map((f) => enrich(f, opts));
  const deduped = deduplicate(enriched);
  const ordered = prioritise(deduped);

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    none: 0,
  };
  const byPriority: Record<Priority, number> = { P1: 0, P2: 0, P3: 0, P4: 0 };
  let maxScore = 0;
  let maxEpss = 0;
  let needsReview = 0;
  let kev = 0;
  for (const f of ordered) {
    bySeverity[f.severity] += 1;
    byPriority[f.priority] += 1;
    if (f.score > maxScore) maxScore = f.score;
    if (f.epss && f.epss.score > maxEpss) maxEpss = f.epss.score;
    if (f.needsReview) needsReview += 1;
    if (f.kev) kev += 1;
  }

  return {
    findings: ordered,
    summary: { total: ordered.length, bySeverity, maxScore, needsReview, byPriority, kev, maxEpss },
  };
}
