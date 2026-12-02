/**
 * Strict CLI argument parsing.
 *
 * This is the CI gate's front door, so it fails closed: an unknown flag, a
 * missing value, or a threshold that is not a number from 0 to 10 is an error
 * (exit 2), never a silently disabled gate. Both `--flag value` and
 * `--flag=value` forms are accepted.
 */

export const INPUT_FORMATS = ["auto", "generic", "npm-audit"] as const;
export type InputFormat = (typeof INPUT_FORMATS)[number];

export interface Args {
  file: string;
  format: InputFormat;
  failOn: number | null;
  out: string | null;
  save: boolean;
  markdown: boolean;
  help: boolean;
  /** Local CISA KEV JSON file. */
  kevFile: string | null;
  /** Local FIRST EPSS CSV file. */
  epssFile: string | null;
  /** Fetch KEV/EPSS from the live feeds. */
  liveIntel: boolean;
  /** Cache directory for live intel (and offline fallback). */
  intelCache: string | null;
  /** Exit non-zero if requested intel could not be loaded. */
  requireIntel: boolean;
  /** Fail the gate on any KEV-listed finding. */
  failOnKev: boolean;
  /** Fail the gate on any finding with EPSS >= this (0-1). */
  failOnEpss: number | null;
  /** EPSS probability (0-1) at/above which a finding becomes P2. */
  epssThreshold: number | null;
}

export const USAGE = `Usage: vuln-triage <findings.json|-> [options]

Input / output:
  --format auto|generic|npm-audit   input format (default: auto)
  --out <file>                      write report (.md → Markdown, else JSON)
  --save                            save JSON + Markdown into reports/
  --markdown                        print the Markdown report to stdout

Exploit intel (CISA KEV + FIRST EPSS):
  --live-intel                      fetch KEV and EPSS from the live feeds
  --intel-cache <dir>               cache live intel here; used when offline
  --kev <file>                      use a local KEV JSON file
  --epss <file>                     use a local EPSS CSV file (.gz ok)
  --epss-threshold <0-1>            EPSS at/above which a finding is P2 (default 0.1)
  --require-intel                   exit 2 if requested intel can't be loaded

CI gate (exit 1 if any condition is met):
  --fail-on <0-10>                  any CVSS score >= threshold
  --fail-on-kev                     any finding is known exploited (KEV)
  --fail-on-epss <0-1>              any finding has EPSS >= threshold
  (findings with an unscoreable CVSS vector also fail any active gate)

  --help                            show this help`;

export class ArgError extends Error {}

/** Parse a CVSS threshold, rejecting anything that is not a finite 0-10 number. */
export function parseThreshold(value: string | undefined, name = "--fail-on"): number {
  if (value === undefined || value.trim() === "") {
    throw new ArgError(`${name} requires a value`);
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0 || n > 10) {
    throw new ArgError(`${name} must be a number from 0 to 10, got "${value}"`);
  }
  return n;
}

/** Parse a probability (0-1), e.g. an EPSS threshold. */
export function parseProbability(value: string | undefined, name: string): number {
  if (value === undefined || value.trim() === "") {
    throw new ArgError(`${name} requires a value`);
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0 || n > 1) {
    throw new ArgError(`${name} must be a probability from 0 to 1, got "${value}"`);
  }
  return n;
}

export function isInputFormat(value: unknown): value is InputFormat {
  return typeof value === "string" && (INPUT_FORMATS as readonly string[]).includes(value);
}

const VALUE_FLAGS = new Set([
  "--format",
  "--fail-on",
  "--out",
  "--kev",
  "--epss",
  "--intel-cache",
  "--fail-on-epss",
  "--epss-threshold",
]);
const BOOLEAN_FLAGS = new Set([
  "--save",
  "--markdown",
  "--help",
  "-h",
  "--live-intel",
  "--require-intel",
  "--fail-on-kev",
]);

export function parseArgs(argv: string[]): Args {
  const args: Args = {
    file: "",
    format: "auto",
    failOn: null,
    out: null,
    save: false,
    markdown: false,
    help: false,
    kevFile: null,
    epssFile: null,
    liveIntel: false,
    intelCache: null,
    requireIntel: false,
    failOnKev: false,
    failOnEpss: null,
    epssThreshold: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;

    // Positional: the input file, or "-" for stdin.
    if (token === "-" || !token.startsWith("-")) {
      if (args.file) throw new ArgError(`Unexpected extra argument "${token}"`);
      args.file = token;
      continue;
    }

    const eq = token.indexOf("=");
    const flag = eq === -1 ? token : token.slice(0, eq);
    const inline = eq === -1 ? undefined : token.slice(eq + 1);

    if (BOOLEAN_FLAGS.has(flag)) {
      if (inline !== undefined) throw new ArgError(`${flag} does not take a value`);
      if (flag === "--save") args.save = true;
      else if (flag === "--markdown") args.markdown = true;
      else if (flag === "--live-intel") args.liveIntel = true;
      else if (flag === "--require-intel") args.requireIntel = true;
      else if (flag === "--fail-on-kev") args.failOnKev = true;
      else args.help = true;
      continue;
    }

    if (!VALUE_FLAGS.has(flag)) {
      throw new ArgError(`Unknown option "${flag}"`);
    }

    let value = inline;
    if (value === undefined) {
      const next = argv[i + 1];
      // Don't swallow the next flag as this flag's value.
      if (next === undefined || (next.startsWith("--") && next !== "-")) {
        throw new ArgError(`${flag} requires a value`);
      }
      value = next;
      i++;
    }

    if (flag === "--fail-on") {
      args.failOn = parseThreshold(value);
    } else if (flag === "--format") {
      if (!isInputFormat(value)) {
        throw new ArgError(`--format must be one of ${INPUT_FORMATS.join(", ")}, got "${value}"`);
      }
      args.format = value;
    } else if (flag === "--fail-on-epss") {
      args.failOnEpss = parseProbability(value, flag);
    } else if (flag === "--epss-threshold") {
      args.epssThreshold = parseProbability(value, flag);
    } else {
      if (value === "") throw new ArgError(`${flag} requires a value`);
      if (flag === "--out") args.out = value;
      else if (flag === "--kev") args.kevFile = value;
      else if (flag === "--epss") args.epssFile = value;
      else args.intelCache = value;
    }
  }

  const intelRequested = args.liveIntel || !!args.kevFile || !!args.epssFile || !!args.intelCache;
  if ((args.failOnKev || args.failOnEpss !== null || args.requireIntel) && !intelRequested && !args.help) {
    // A KEV/EPSS gate with no intel source would always pass — refuse it.
    throw new ArgError(
      "--fail-on-kev, --fail-on-epss and --require-intel need an intel source " +
        "(--live-intel, --intel-cache, --kev or --epss)",
    );
  }

  if (!args.file && !args.help) {
    throw new ArgError("Missing input file (use - to read from stdin)");
  }
  return args;
}
