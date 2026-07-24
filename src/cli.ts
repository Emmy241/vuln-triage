/**
 * Command-line interface — and a CI gate.
 *
 * Usage:
 *   vuln-triage <findings.json|-> [options]
 *
 * Options:
 *   --format <auto|generic|npm-audit>   input format (default: auto)
 *   --fail-on <score>                   exit non-zero if any finding >= score
 *   --out <file>                        write the report to this path
 *                                       (.md → Markdown, otherwise JSON)
 *   --save                              auto-save JSON + Markdown into reports/
 *   --markdown                          print the Markdown report to stdout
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

interface Args {
  file: string;
  format: "auto" | "generic" | "npm-audit";
  failOn: number | null;
  out: string | null;
  save: boolean;
  markdown: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = {
    file: "",
    format: "auto",
    failOn: null,
    out: null,
    save: false,
    markdown: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--format") args.format = argv[++i] as Args["format"];
    else if (a === "--fail-on") args.failOn = Number(argv[++i]);
    else if (a === "--out") args.out = argv[++i] ?? null;
    else if (a === "--save") args.save = true;
    else if (a === "--markdown") args.markdown = true;
    else if (a && !a.startsWith("--")) args.file = a;
  }
  if (!args.file) {
    console.error(
      "Usage: vuln-triage <findings.json|-> [--format auto|generic|npm-audit] " +
        "[--fail-on <score>] [--out <file>] [--save] [--markdown]",
    );
    process.exit(2);
  }
  return args;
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
    console.log(
      `[${SEVERITY_LABEL[f.severity]}] ${score}  ${f.asset}  —  ${f.title}  (SLA ${f.remediationSlaDays}d)`,
    );
  }
  const s = report.summary;
  console.log("---------------------------");
  console.log(
    `Total: ${s.total}  |  crit ${s.bySeverity.critical}  high ${s.bySeverity.high}  ` +
      `med ${s.bySeverity.medium}  low ${s.bySeverity.low}  |  max score ${s.maxScore.toFixed(1)}`,
  );
  if (report.meta.gate !== "n/a") {
    console.log(`Gate: ${report.meta.gate.toUpperCase()} (threshold ${report.meta.failOn?.toFixed(1)})`);
  }
}

function main(): void {
  const args = parseArgs(process.argv.slice(2));

  let raw: unknown;
  try {
    raw = JSON.parse(readInput(args.file));
  } catch (err) {
    console.error(`Could not read/parse input: ${(err as Error).message}`);
    process.exit(2);
  }

  const result = triage(ingest(raw, args.format));
  const report = enrichResult(result, { failOn: args.failOn });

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
    console.error(
      `\nFAIL: max score ${report.summary.maxScore.toFixed(1)} >= threshold ${args.failOn!.toFixed(1)}`,
    );
    process.exit(1);
  }
}

main();
