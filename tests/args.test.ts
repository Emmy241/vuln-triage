import { describe, it, expect } from "vitest";
import { parseArgs, ArgError } from "../src/args.js";

describe("parseArgs (fails closed)", () => {
  it("accepts --flag value and --flag=value forms", () => {
    expect(parseArgs(["f.json", "--fail-on", "7"]).failOn).toBe(7);
    expect(parseArgs(["f.json", "--fail-on=7.5"]).failOn).toBe(7.5);
    expect(parseArgs(["f.json", "--format=npm-audit"]).format).toBe("npm-audit");
  });

  it("rejects a non-numeric threshold instead of disabling the gate", () => {
    expect(() => parseArgs(["f.json", "--fail-on", "abc"])).toThrow(ArgError);
    expect(() => parseArgs(["f.json", "--fail-on="])).toThrow(/requires a value/);
  });

  it("rejects out-of-range thresholds", () => {
    expect(() => parseArgs(["f.json", "--fail-on", "11"])).toThrow(/0 to 10/);
    expect(() => parseArgs(["f.json", "--fail-on", "-1"])).toThrow(ArgError);
  });

  it("rejects a missing value rather than swallowing the next flag", () => {
    expect(() => parseArgs(["f.json", "--fail-on"])).toThrow(/requires a value/);
    expect(() => parseArgs(["f.json", "--fail-on", "--save"])).toThrow(/requires a value/);
  });

  it("rejects unknown options (typos must not silently drop the gate)", () => {
    expect(() => parseArgs(["f.json", "--fail-onn", "7"])).toThrow(/Unknown option/);
    expect(() => parseArgs(["f.json", "--failOn=7"])).toThrow(/Unknown option/);
  });

  it("validates --format", () => {
    expect(() => parseArgs(["f.json", "--format", "trivy"])).toThrow(/--format/);
  });

  it("accepts - for stdin and rejects extra positionals", () => {
    expect(parseArgs(["-"]).file).toBe("-");
    expect(() => parseArgs(["a.json", "b.json"])).toThrow(/extra argument/);
  });

  it("requires an input file unless --help is given", () => {
    expect(() => parseArgs([])).toThrow(/Missing input/);
    expect(parseArgs(["--help"]).help).toBe(true);
  });
});

describe("parseArgs — exploit intel", () => {
  it("parses intel flags", () => {
    const a = parseArgs([
      "f.json", "--live-intel", "--intel-cache", ".cache", "--fail-on-kev",
      "--fail-on-epss=0.5", "--epss-threshold", "0.2", "--require-intel",
    ]);
    expect(a).toMatchObject({
      liveIntel: true, intelCache: ".cache", failOnKev: true,
      failOnEpss: 0.5, epssThreshold: 0.2, requireIntel: true,
    });
  });

  it("rejects EPSS thresholds outside 0-1 (e.g. a percentage)", () => {
    expect(() => parseArgs(["f.json", "--live-intel", "--fail-on-epss", "50"])).toThrow(/0 to 1/);
  });

  it("refuses an intel gate with no intel source (it could never fail)", () => {
    expect(() => parseArgs(["f.json", "--fail-on-kev"])).toThrow(/intel source/);
    expect(() => parseArgs(["f.json", "--fail-on-epss", "0.5"])).toThrow(/intel source/);
    expect(() => parseArgs(["f.json", "--fail-on-kev", "--kev", "k.json"])).not.toThrow();
  });
});
