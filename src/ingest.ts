/**
 * Ingest adapters: turn source-specific formats into our normalised `Finding`.
 *
 * Two adapters ship here:
 *   - `parseGenericFindings`  — our own JSON array of findings (validated by zod)
 *   - `parseNpmAudit`         — the JSON emitted by `npm audit --json`
 *
 * Adding a new source (HackerOne export, Trivy, Burp, etc.) means writing one
 * more adapter that returns `Finding[]`. That is a deliberately easy extension
 * point — a good place to add your own next.
 */

import { FindingSchema, type Finding } from "./types.js";

/** Parse and validate our own generic findings format (a JSON array). */
export function parseGenericFindings(raw: unknown): Finding[] {
  if (!Array.isArray(raw)) {
    throw new Error("Expected a JSON array of findings");
  }
  return raw.map((item, index) => {
    const result = FindingSchema.safeParse(item);
    if (!result.success) {
      throw new Error(
        `Finding at index ${index} is invalid: ${result.error.issues
          .map((i) => `${i.path.join(".")} ${i.message}`)
          .join("; ")}`,
      );
    }
    return result.data;
  });
}

/**
 * Map npm's audit severity words to a representative CVSS base score.
 * npm audit does not always expose a CVSS vector, so when only a word is
 * available we substitute a mid-band score for that word. If a real vector or
 * numeric score is present we prefer it downstream.
 */
const NPM_SEVERITY_SCORE: Record<string, number> = {
  critical: 9.5,
  high: 7.5,
  moderate: 5.0,
  low: 2.0,
  info: 0.0,
};

interface NpmAuditVulnerability {
  name?: string;
  severity?: string;
  via?: Array<string | { title?: string; source?: number; cvss?: { score?: number; vectorString?: string } }>;
}

interface NpmAuditReport {
  vulnerabilities?: Record<string, NpmAuditVulnerability>;
}

/**
 * Parse `npm audit --json` output (npm v7+ schema) into normalised findings.
 * One finding is produced per vulnerable package.
 */
export function parseNpmAudit(raw: unknown): Finding[] {
  const report = raw as NpmAuditReport;
  const vulns = report.vulnerabilities ?? {};
  const findings: Finding[] = [];

  for (const [pkg, vuln] of Object.entries(vulns)) {
    const severityWord = (vuln.severity ?? "info").toLowerCase();

    // Try to recover a real CVSS vector/score from the `via` advisories.
    let cvssVector: string | undefined;
    let cvssScore: number | undefined;
    let title = `Vulnerability in ${pkg}`;

    for (const via of vuln.via ?? []) {
      if (typeof via === "object") {
        if (via.title) title = via.title;
        if (via.cvss?.vectorString) cvssVector = via.cvss.vectorString;
        if (typeof via.cvss?.score === "number") cvssScore = via.cvss.score;
      }
    }

    findings.push({
      title,
      asset: pkg,
      source: "npm-audit",
      cvssVector,
      cvssScore: cvssScore ?? NPM_SEVERITY_SCORE[severityWord] ?? 0,
    });
  }

  return findings;
}

/** Dispatch on a `--format` flag or auto-detect the shape of the JSON. */
export function ingest(raw: unknown, format: "auto" | "generic" | "npm-audit" = "auto"): Finding[] {
  if (format === "generic") return parseGenericFindings(raw);
  if (format === "npm-audit") return parseNpmAudit(raw);

  // auto: npm audit reports are objects with a `vulnerabilities` key.
  if (raw && typeof raw === "object" && !Array.isArray(raw) && "vulnerabilities" in raw) {
    return parseNpmAudit(raw);
  }
  return parseGenericFindings(raw);
}
