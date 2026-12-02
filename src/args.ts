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
}

export const USAGE =
  "Usage: vuln-triage <findings.json|-> [--format auto|generic|npm-audit] " +
  "[--fail-on <0-10>] [--out <file>] [--save] [--markdown] [--help]";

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

export function isInputFormat(value: unknown): value is InputFormat {
  return typeof value === "string" && (INPUT_FORMATS as readonly string[]).includes(value);
}

const VALUE_FLAGS = new Set(["--format", "--fail-on", "--out"]);
const BOOLEAN_FLAGS = new Set(["--save", "--markdown", "--help", "-h"]);

export function parseArgs(argv: string[]): Args {
  const args: Args = {
    file: "",
    format: "auto",
    failOn: null,
    out: null,
    save: false,
    markdown: false,
    help: false,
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
    } else {
      if (value === "") throw new ArgError("--out requires a value");
      args.out = value;
    }
  }

  if (!args.file && !args.help) {
    throw new ArgError("Missing input file (use - to read from stdin)");
  }
  return args;
}
