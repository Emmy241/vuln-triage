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
