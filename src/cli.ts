#!/usr/bin/env node
/**
 * Command-line interface — and a CI gate.
 *
 * Usage:
 *   vuln-triage <findings.json|-> [options]
 *
 * Options:
 *   --format <auto|generic|npm-audit>   input format (default: auto)
 *   --fail-on <0-10>                    exit non-zero if any finding >= score,
 *                                       or if any finding could not be scored
 *   --out <file>                        write the report to this path
 *                                       (.md → Markdown, otherwise JSON)
 *   --save                              auto-save JSON + Markdown into reports/
 *   --markdown                          print the Markdown report to stdout
 *   --live-intel / --kev / --epss / --intel-cache   CISA KEV + FIRST EPSS intel
 *   --fail-on-kev / --fail-on-epss <0-1>            exploit-intel gates
 *   --help                              show full usage
 *
 * Exit codes: 0 = pass, 1 = gate failed, 2 = usage or input error.
 *
 * Examples:
 *   vuln-triage examples/findings.sample.json --fail-on 9.0 --save
 *   npm audit --json | vuln-triage - --format npm-audit --fail-on 7.0 --out audit.md
 */

import { readFileSync } from "node:fs";
import { ingest } from "./ingest.js";
import { triage, collectCves } from "./triage.js";
import { enrichResult, renderJson, renderMarkdown, formatPct, describeIntel } from "./report.js";
import { loadIntel, missingIntel, type ThreatIntel } from "./intel.js";
import type { Finding } from "./types.js";
import { saveReport, writeToPath } from "./persist.js";
import type { Severity } from "./types.js";
import { ArgError, USAGE, parseArgs, type Args } from "./args.js";

function getArgs(): Args {
  try {
    return parseArgs(process.argv.slice(2));
  } catch (err) {
    if (err instanceof ArgError) {
      console.error(`Error: ${err.message}\n${USAGE}`);
      process.exit(2);
    }
    throw err;
  }
}

function readInput(file: string): string {
  return readFileSync(file === "-" ? 0 : file, "utf8");
}

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "CRIT",
  high: "HIGH",
  medium: "MED ",
  low: "LOW ",
  none: "NONE",
};

function printConsole(report: ReturnType<typeof enrichResult>): void {
  console.log("\nVulnerability Triage Report");
  console.log("===========================");
  for (const f of report.findings) {
    const score = f.score.toFixed(1).padStart(4);
    const label = f.needsReview ? "REVW" : SEVERITY_LABEL[f.severity];
    const intel = report.meta.intel
      ? `${f.priority}  ${f.kev ? "KEV" : "   "}  ${(f.epss ? formatPct(f.epss.score) : "-").padStart(6)}  `
      : "";
    console.log(
      `[${label}] ${score}  ${intel}${f.asset}  —  ${f.title}  (SLA ${f.remediationSlaDays}d)`,
    );
  }
  const s = report.summary;
  console.log("---------------------------");
  console.log(
    `Total: ${s.total}  |  crit ${s.bySeverity.critical}  high ${s.bySeverity.high}  ` +
      `med ${s.bySeverity.medium}  low ${s.bySeverity.low}  |  max score ${s.maxScore.toFixed(1)}`,
  );
  if (report.meta.intel) {
    console.log(
      `Priority: P1 ${s.byPriority.P1}  P2 ${s.byPriority.P2}  P3 ${s.byPriority.P3}  P4 ${s.byPriority.P4}` +
        `  |  KEV ${s.kev}  |  max EPSS ${formatPct(s.maxEpss)}`,
    );
    const line = describeIntel(report.meta.intel);
    if (line) console.log(`Intel: ${line}`);
  }
  if (s.needsReview > 0) {
    console.log(`Needs review: ${s.needsReview} finding(s) have an unscoreable CVSS vector`);
  }
  if (report.meta.gate !== "n/a") {
    console.log(`Gate: ${report.meta.gate.toUpperCase()}`);
  }
}

async function getIntel(args: Args, findings: Finding[]): Promise<ThreatIntel | undefined> {
  const wanted = args.liveIntel || !!args.kevFile || !!args.epssFile || !!args.intelCache;
  if (!wanted) return undefined;

  const intel = await loadIntel({
    ...(args.kevFile ? { kevFile: args.kevFile } : {}),
    ...(args.epssFile ? { epssFile: args.epssFile } : {}),
    ...(args.intelCache ? { cacheDir: args.intelCache } : {}),
    live: args.liveIntel,
    cves: collectCves(findings),
  });
  for (const w of intel.meta.warnings) console.error(`intel: ${w}`);

  // Fail closed: a KEV/EPSS gate that can't see its feed must not pass, and
  // --require-intel demands every feed that has a configured source.
  const kevConfigured = args.liveIntel || !!args.intelCache || !!args.kevFile;
  const epssConfigured = args.liveIntel || !!args.intelCache || !!args.epssFile;
  const missing = missingIntel(intel, {
    kev: args.failOnKev || (args.requireIntel && kevConfigured),
    epss: args.failOnEpss !== null || (args.requireIntel && epssConfigured),
  });
  if (missing.length > 0) {
    console.error(`Error: required exploit intel unavailable: ${missing.join(", ")}`);
    process.exit(2);
  }
  return intel;
}

async function main(): Promise<void> {
  const args = getArgs();
  if (args.help) {
    console.log(USAGE);
    return;
  }

  let raw: unknown;
  try {
    raw = JSON.parse(readInput(args.file));
  } catch (err) {
    console.error(`Could not read/parse input: ${(err as Error).message}`);
    process.exit(2);
  }

  let findings: Finding[];
  try {
    findings = ingest(raw, args.format);
  } catch (err) {
    console.error(`Invalid input: ${(err as Error).message}`);
    process.exit(2);
  }

  const intel = await getIntel(args, findings);

  let report: ReturnType<typeof enrichResult>;
  try {
    report = enrichResult(
      triage(findings, {
        ...(intel ? { intel } : {}),
        ...(args.epssThreshold !== null ? { epssThreshold: args.epssThreshold } : {}),
      }),
      {
        failOn: args.failOn,
        failOnKev: args.failOnKev,
        failOnEpss: args.failOnEpss,
        ...(intel ? { intel: intel.meta } : {}),
      },
    );
  } catch (err) {
    console.error(`Invalid input: ${(err as Error).message}`);
    process.exit(2);
  }

  // Output: Markdown to stdout if asked, otherwise the console table.
  if (args.markdown) {
    console.log(renderMarkdown(report));
  } else {
    printConsole(report);
  }

  // --out: write to an explicit path; extension decides format.
  if (args.out) {
    const isMd = args.out.toLowerCase().endsWith(".md");
    const content = isMd ? renderMarkdown(report) : renderJson(report);
    const path = writeToPath(args.out, content);
    console.error(`Report written to ${path}`);
  }

  // --save: auto-save both formats into reports/ with a timestamp.
  if (args.save) {
    const jsonPath = saveReport(renderJson(report), "json");
    const mdPath = saveReport(renderMarkdown(report), "md");
    console.error(`Saved ${jsonPath} and ${mdPath}`);
  }

  // CI gate: fail the build when the batch is too risky.
  if (report.meta.gate === "fail") {
    console.error(`\nFAIL: ${report.meta.gateReasons.join("; ")}`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`Unexpected error: ${(err as Error).message}`);
  process.exit(2);
});
