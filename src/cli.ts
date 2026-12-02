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
 *   --help                              show usage
 *
 * Exit codes: 0 = pass, 1 = gate failed, 2 = usage or input error.
 *
 * Examples:
 *   vuln-triage examples/findings.sample.json --fail-on 9.0 --save
 *   npm audit --json | vuln-triage - --format npm-audit --fail-on 7.0 --out audit.md
 */

import { readFileSync } from "node:fs";
import { ingest } from "./ingest.js";
import { triage } from "./triage.js";
import { enrichResult, renderJson, renderMarkdown } from "./report.js";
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
    console.log(
      `[${label}] ${score}  ${f.asset}  —  ${f.title}  (SLA ${f.remediationSlaDays}d)`,
    );
  }
  const s = report.summary;
  console.log("---------------------------");
  console.log(
    `Total: ${s.total}  |  crit ${s.bySeverity.critical}  high ${s.bySeverity.high}  ` +
      `med ${s.bySeverity.medium}  low ${s.bySeverity.low}  |  max score ${s.maxScore.toFixed(1)}`,
  );
  if (s.needsReview > 0) {
    console.log(`Needs review: ${s.needsReview} finding(s) have an unscoreable CVSS vector`);
  }
  if (report.meta.gate !== "n/a") {
    console.log(`Gate: ${report.meta.gate.toUpperCase()} (threshold ${report.meta.failOn?.toFixed(1)})`);
  }
}

function main(): void {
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

  let report: ReturnType<typeof enrichResult>;
  try {
    report = enrichResult(triage(ingest(raw, args.format)), { failOn: args.failOn });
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

main();
