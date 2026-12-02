/**
 * Reporting layer: turns a raw TriageResult into an enriched, presentable
 * report — with metadata, a pass/fail gate verdict, and severity percentages —
 * and renders it either as pretty JSON or as a human-readable Markdown report
 * suitable for pasting into a pull request, ticket, or email.
 */

import type { TriageResult, TriagedFinding, Severity, TriageSummary } from "./types.js";
import { VERSION } from "./version.js";

const TOOL = "vuln-triage";

export interface ReportMeta {
  tool: string;
  version: string;
  /** ISO-8601 timestamp of when the report was generated. */
  generatedAt: string;
  /** The CI gate threshold used, if any. */
  failOn: number | null;
  /** Gate verdict: does the batch cross the threshold? */
  gate: "pass" | "fail" | "n/a";
  /** Why the gate failed (empty when it passed or was not run). */
  gateReasons: string[];
  /** Path the report was written to, if it was saved. */
  savedTo?: string;
}

export interface EnrichedSummary extends TriageSummary {
  /** Share of findings in each band, rounded to whole percent. */
  bySeverityPercent: Record<Severity, number>;
}

export interface TriageReport {
  meta: ReportMeta;
  summary: EnrichedSummary;
  findings: TriagedFinding[];
}

/** Wrap a raw result with metadata, a gate verdict and severity percentages. */
export function enrichResult(
  result: TriageResult,
  opts: { failOn?: number | null } = {},
): TriageReport {
  const failOn = opts.failOn ?? null;
  if (failOn !== null && !(Number.isFinite(failOn) && failOn >= 0 && failOn <= 10)) {
    // Never let a bad threshold silently disable the gate.
    throw new Error(`Invalid fail-on threshold: ${failOn} (expected a number from 0 to 10)`);
  }

  const gateReasons: string[] = [];
  if (failOn !== null) {
    if (result.summary.maxScore >= failOn) {
      gateReasons.push(
        `max score ${result.summary.maxScore.toFixed(1)} >= threshold ${failOn.toFixed(1)}`,
      );
    }
    if (result.summary.needsReview > 0) {
      gateReasons.push(
        `${result.summary.needsReview} finding(s) have an unscoreable CVSS vector and need review`,
      );
    }
  }
  const gate: ReportMeta["gate"] =
    failOn === null ? "n/a" : gateReasons.length > 0 ? "fail" : "pass";

  const total = result.summary.total || 1; // avoid divide-by-zero
  const bands: Severity[] = ["critical", "high", "medium", "low", "none"];
  const bySeverityPercent = Object.fromEntries(
    bands.map((b) => [b, Math.round((result.summary.bySeverity[b] / total) * 100)]),
  ) as Record<Severity, number>;

  return {
    meta: {
      tool: TOOL,
      version: VERSION,
      generatedAt: new Date().toISOString(),
      failOn,
      gate,
      gateReasons,
    },
    summary: { ...result.summary, bySeverityPercent },
    findings: result.findings,
  };
}

/** Pretty-printed JSON. */
export function renderJson(report: TriageReport): string {
  return JSON.stringify(report, null, 2);
}

const BADGE: Record<Severity, string> = {
  critical: "🔴 CRITICAL",
  high: "🟠 HIGH",
  medium: "🟡 MEDIUM",
  low: "🔵 LOW",
  none: "⚪ NONE",
};

/** Render a full Markdown report — headings, a summary table, and a findings table. */
export function renderMarkdown(report: TriageReport): string {
  const { meta, summary, findings } = report;
  const lines: string[] = [];

  lines.push(`# Vulnerability Triage Report`);
  lines.push("");
  lines.push(`- **Generated:** ${meta.generatedAt}`);
  lines.push(`- **Tool:** ${meta.tool} v${meta.version}`);
  if (meta.failOn !== null) {
    const verdict = meta.gate === "fail" ? "❌ FAIL" : "✅ PASS";
    lines.push(`- **CI gate:** ${verdict} (threshold ${meta.failOn.toFixed(1)}, max score ${summary.maxScore.toFixed(1)})`);
    for (const reason of meta.gateReasons) lines.push(`  - ${reason}`);
  }
  if (summary.needsReview > 0) {
    lines.push(`- **⚠️ Needs review:** ${summary.needsReview} finding(s) could not be scored`);
  }
  lines.push("");

  lines.push(`## Summary`);
  lines.push("");
  lines.push(`| Severity | Count | Share |`);
  lines.push(`| --- | ---: | ---: |`);
  for (const band of ["critical", "high", "medium", "low", "none"] as Severity[]) {
    if (summary.bySeverity[band] > 0) {
      lines.push(`| ${BADGE[band]} | ${summary.bySeverity[band]} | ${summary.bySeverityPercent[band]}% |`);
    }
  }
  lines.push(`| **Total** | **${summary.total}** | |`);
  lines.push("");

  lines.push(`## Findings (highest risk first)`);
  lines.push("");
  if (findings.length === 0) {
    lines.push(`_No findings._`);
  } else {
    lines.push(`| # | Severity | Score | Asset | Finding | Source | SLA |`);
    lines.push(`| ---: | --- | ---: | --- | --- | --- | ---: |`);
    findings.forEach((f, i) => {
      const title = f.title.replace(/\|/g, "\\|"); // escape pipes for the table
      const badge = f.needsReview ? "⚠️ REVIEW" : BADGE[f.severity];
      lines.push(
        `| ${i + 1} | ${badge} | ${f.score.toFixed(1)} | \`${f.asset}\` | ${title} | ${f.source} | ${f.remediationSlaDays}d |`,
      );
    });
  }
  lines.push("");
  lines.push(`---`);
  lines.push(`_Generated by ${meta.tool} — CVSS v3.1 scoring, deduplicated and risk-ranked._`);
  lines.push("");

  return lines.join("\n");
}
