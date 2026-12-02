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
import { scoreFromVector } from "./cvss.js";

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

type NpmAuditAdvisory = {
  title?: string;
  source?: number;
  url?: string;
  severity?: string;
  cvss?: { score?: number | null; vectorString?: string | null };
};

interface NpmAuditVulnerability {
  name?: string;
  severity?: string;
  via?: Array<string | NpmAuditAdvisory>;
}

interface NpmAuditReport {
  vulnerabilities?: Record<string, NpmAuditVulnerability>;
}

/** Score for a severity word, or undefined if the word is unknown. */
function severityWordScore(word: string | undefined): number | undefined {
  return word === undefined ? undefined : NPM_SEVERITY_SCORE[word.toLowerCase()];
}

function isScoreableVector(vector: string): boolean {
  try {
    scoreFromVector(vector);
    return true;
  } catch {
    return false;
  }
}

/**
 * Best available score for one advisory.
 *
 * npm reports `cvss: { score: 0, vectorString: null }` for advisories that have
 * no CVSS data, so a score of 0 means "unknown", NOT "harmless". Treating it as
 * a real 0 would let a critical advisory through the gate.
 */
function advisoryScore(adv: NpmAuditAdvisory): number | undefined {
  if (adv.cvss?.vectorString) {
    try {
      return scoreFromVector(adv.cvss.vectorString);
    } catch {
      // fall through to the numeric score / severity word
    }
  }
  const numeric = adv.cvss?.score;
  if (typeof numeric === "number" && numeric > 0) return numeric;
  return severityWordScore(adv.severity);
}

/**
 * Parse `npm audit --json` output (npm v7+ schema) into normalised findings.
 * One finding is produced per vulnerable package, representing its *worst*
 * advisory. Packages that are only vulnerable through a dependency (`via`
 * entries that are plain strings) say so in their title.
 */
export function parseNpmAudit(raw: unknown): Finding[] {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Expected an npm audit JSON object");
  }
  const report = raw as NpmAuditReport;
  const vulns = report.vulnerabilities ?? {};
  const findings: Finding[] = [];

  for (const [pkg, vuln] of Object.entries(vulns)) {
    const packageScore = severityWordScore(vuln.severity ?? "info") ?? 0;

    let worst: { adv: NpmAuditAdvisory; score: number } | undefined;
    const viaPackages: string[] = [];

    for (const via of vuln.via ?? []) {
      if (typeof via === "string") {
        viaPackages.push(via);
        continue;
      }
      const score = advisoryScore(via) ?? packageScore;
      if (!worst || score > worst.score) worst = { adv: via, score };
    }

    const title =
      worst?.adv.title ??
      (viaPackages.length > 0
        ? `Vulnerable dependency in ${pkg} (via ${viaPackages.join(", ")})`
        : `Vulnerability in ${pkg}`);

    // npm's package-level severity is itself a floor: it already accounts for
    // every advisory, including transitive ones we only see by name.
    const cvssScore = Math.max(worst?.score ?? 0, packageScore);
    const vector = worst?.adv.cvss?.vectorString ?? undefined;
    // Only forward a vector that actually scores and isn't below npm's floor.
    const useVector =
      vector !== undefined && isScoreableVector(vector) && worst!.score >= packageScore;

    findings.push({
      ...(worst?.adv.source !== undefined ? { id: `npm-advisory-${worst.adv.source}` } : {}),
      title,
      asset: pkg,
      source: "npm-audit",
      ...(worst?.adv.url ? { description: worst.adv.url } : {}),
      ...(useVector ? { cvssVector: vector } : {}),
      cvssScore,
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
