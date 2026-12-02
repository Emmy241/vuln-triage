/**
 * Reporting layer: turns a raw TriageResult into an enriched, presentable
 * report — with metadata, a pass/fail gate verdict, and severity percentages —
 * and renders it either as pretty JSON or as a human-readable Markdown report
 * suitable for pasting into a pull request, ticket, or email.
 */

import type { TriageResult, TriagedFinding, Severity, TriageSummary, Priority } from "./types.js";
import type { IntelMeta } from "./intel.js";
import { VERSION } from "./version.js";

const TOOL = "vuln-triage";

export interface ReportMeta {
  tool: string;
  version: string;
  /** ISO-8601 timestamp of when the report was generated. */
  generatedAt: string;
  /** The CI gate CVSS threshold used, if any. */
  failOn: number | null;
  /** Whether the gate fails on any KEV-listed finding. */
  failOnKev: boolean;
  /** The CI gate EPSS threshold (0-1) used, if any. */
  failOnEpss: number | null;
  /** Gate verdict: does the batch cross any configured threshold? */
  gate: "pass" | "fail" | "n/a";
  /** Why the gate failed (empty when it passed or was not run). */
  gateReasons: string[];
  /** Path the report was written to, if it was saved. */
  savedTo?: string;
  /** Where exploit intel came from, its freshness, and any warnings. */
  intel?: IntelMeta;
}

export interface GateOptions {
  /** Fail if any finding's CVSS score is >= this (0-10). */
  failOn?: number | null;
  /** Fail if any finding is in the CISA KEV catalog. */
  failOnKev?: boolean;
  /** Fail if any finding's EPSS probability is >= this (0-1). */
  failOnEpss?: number | null;
  /** Intel provenance to record in the report. */
  intel?: IntelMeta;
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
export function enrichResult(result: TriageResult, opts: GateOptions = {}): TriageReport {
  const failOn = opts.failOn ?? null;
  const failOnKev = opts.failOnKev ?? false;
  const failOnEpss = opts.failOnEpss ?? null;
  // Never let a bad threshold silently disable the gate.
  if (failOn !== null && !(Number.isFinite(failOn) && failOn >= 0 && failOn <= 10)) {
    throw new Error(`Invalid fail-on threshold: ${failOn} (expected a number from 0 to 10)`);
  }
  if (failOnEpss !== null && !(Number.isFinite(failOnEpss) && failOnEpss >= 0 && failOnEpss <= 1)) {
    throw new Error(`Invalid EPSS threshold: ${failOnEpss} (expected a number from 0 to 1)`);
  }

  const s = result.summary;
  const gateActive = failOn !== null || failOnKev || failOnEpss !== null;
  const gateReasons: string[] = [];
  if (gateActive) {
    if (failOn !== null && s.maxScore >= failOn) {
      gateReasons.push(`max score ${s.maxScore.toFixed(1)} >= threshold ${failOn.toFixed(1)}`);
    }
    if (failOnKev && s.kev > 0) {
      gateReasons.push(`${s.kev} finding(s) are known exploited (CISA KEV)`);
    }
    if (failOnEpss !== null) {
      const over = result.findings.filter((f) => f.epss && f.epss.score >= failOnEpss).length;
      if (over > 0) {
        gateReasons.push(`${over} finding(s) have EPSS >= ${formatPct(failOnEpss)}`);
      }
    }
    if (s.needsReview > 0) {
      gateReasons.push(`${s.needsReview} finding(s) have an unscoreable CVSS vector and need review`);
    }
  }
  const gate: ReportMeta["gate"] = !gateActive ? "n/a" : gateReasons.length > 0 ? "fail" : "pass";

  const total = s.total || 1; // avoid divide-by-zero
  const bands: Severity[] = ["critical", "high", "medium", "low", "none"];
  const bySeverityPercent = Object.fromEntries(
    bands.map((b) => [b, Math.round((s.bySeverity[b] / total) * 100)]),
  ) as Record<Severity, number>;

  return {
    meta: {
      tool: TOOL,
      version: VERSION,
      generatedAt: new Date().toISOString(),
      failOn,
      failOnKev,
      failOnEpss,
      gate,
      gateReasons,
      ...(opts.intel ? { intel: opts.intel } : {}),
    },
    summary: { ...s, bySeverityPercent },
    findings: result.findings,
  };
}

/** Format a 0-1 probability as a percentage, e.g. 0.9436 -> "94.4%". */
export function formatPct(p: number): string {
  const pct = p * 100;
  return `${pct >= 10 || pct === 0 ? pct.toFixed(1) : pct.toPrecision(2)}%`;
}

/** One-line description of intel provenance, or undefined if none was used. */
export function describeIntel(intel?: IntelMeta): string | undefined {
  if (!intel || (intel.kev.source === "none" && intel.epss.source === "none")) return undefined;
  const kev =
    intel.kev.source === "none"
      ? "KEV: none"
      : `KEV: ${intel.kev.source}${intel.kev.catalogVersion ? ` ${/^\d/.test(intel.kev.catalogVersion) ? "v" : ""}${intel.kev.catalogVersion}` : ""} (${intel.kev.count} CVEs)`;
  const epss =
    intel.epss.source === "none"
      ? "EPSS: none"
      : `EPSS: ${intel.epss.source}${intel.epss.scoreDate ? ` ${intel.epss.scoreDate}` : ""}`;
  return `${kev} · ${epss}`;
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

const PRIORITIES: Priority[] = ["P1", "P2", "P3", "P4"];

function kevCell(f: TriagedFinding): string {
  if (!f.kev) return "–";
  return `🚨 ${f.kev.cve}${f.kev.ransomware ? " (ransomware)" : ""}`;
}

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
  const intelLine = describeIntel(meta.intel);
  if (intelLine) lines.push(`- **Exploit intel:** ${intelLine}`);
  for (const w of meta.intel?.warnings ?? []) lines.push(`- ⚠️ ${w}`);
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

  if (meta.intel) {
    lines.push(
      `**Priority:** ${PRIORITIES.map((p) => `${p} ${summary.byPriority[p]}`).join(" · ")}` +
        ` — **KEV:** ${summary.kev} · **max EPSS:** ${formatPct(summary.maxEpss)}`,
    );
    lines.push("");
  }

  lines.push(`## Findings (highest risk first)`);
  lines.push("");
  if (findings.length === 0) {
    lines.push(`_No findings._`);
  } else {
    lines.push(`| # | Priority | Severity | Score | KEV | EPSS | Asset | Finding | Source | SLA |`);
    lines.push(`| ---: | --- | --- | ---: | --- | ---: | --- | --- | --- | ---: |`);
    findings.forEach((f, i) => {
      const title = f.title.replace(/\|/g, "\\|"); // escape pipes for the table
      const badge = f.needsReview ? "⚠️ REVIEW" : BADGE[f.severity];
      lines.push(
        `| ${i + 1} | ${f.priority} | ${badge} | ${f.score.toFixed(1)} | ${kevCell(f)} | ${f.epss ? formatPct(f.epss.score) : "–"} | \`${f.asset}\` | ${title} | ${f.source} | ${f.remediationSlaDays}d |`,
      );
    });
  }
  lines.push("");
  lines.push(`---`);
  lines.push(
    `_Generated by ${meta.tool} — CVSS v3.1 scoring${meta.intel ? " with CISA KEV + FIRST EPSS exploit intel" : ""}, deduplicated and risk-ranked._`,
  );
  lines.push("");

  return lines.join("\n");
}
