import { describe, it, expect } from "vitest";
import { spawnSync } from "node:child_process";

/** Run the real CLI end to end and return its exit code + output. */
function cli(args: string[], input?: string) {
  const r = spawnSync(process.execPath, ["--import", "tsx", "src/cli.ts", ...args], {
    input,
    encoding: "utf8",
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

describe("CLI exit codes", { timeout: 30_000 }, () => {
  it("exits 1 when the gate fails", () => {
    expect(cli(["examples/findings.sample.json", "--fail-on", "9"]).code).toBe(1);
    // --flag=value form is honoured (Log4Shell scores 10.0).
    expect(cli(["examples/findings.sample.json", "--fail-on=10.0"]).code).toBe(1);
  });

  it("exits 0 when the gate passes", () => {
    expect(cli(["-", "--fail-on", "7"], JSON.stringify([{ title: "t", asset: "a", cvssScore: 2 }])).code).toBe(0);
  });

  it("exits 2 on a bad threshold or unknown flag (never 0)", () => {
    expect(cli(["examples/findings.sample.json", "--fail-on", "abc"]).code).toBe(2);
    expect(cli(["examples/findings.sample.json", "--fial-on", "7"]).code).toBe(2);
  });

  it("exits 2 on invalid input", () => {
    expect(cli(["-"], "{not json").code).toBe(2);
    expect(cli(["-"], JSON.stringify([{ title: "no asset" }])).code).toBe(2);
  });

  it("fails the gate for an npm audit critical with no CVSS data", () => {
    const audit = {
      vulnerabilities: {
        lodash: { severity: "critical", via: [{ source: 1, title: "PP", cvss: { score: 0, vectorString: null } }] },
      },
    };
    const r = cli(["-", "--fail-on", "7"], JSON.stringify(audit));
    expect(r.code).toBe(1);
    expect(r.out).toContain("[CRIT]");
  });
});

describe("CLI exploit intel", { timeout: 30_000 }, () => {
  const files = ["--kev", "examples/intel/kev.sample.json", "--epss", "examples/intel/epss.sample.csv"];

  it("fails the KEV gate when a finding is known exploited", () => {
    const r = cli(["examples/findings.intel.json", ...files, "--fail-on-kev"]);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/P1\s+KEV/);
    expect(r.err).toContain("known exploited");
  });

  it("re-ranks: the KEV finding outranks the unexploited 9.8", () => {
    const r = cli(["examples/findings.intel.json", ...files]);
    expect(r.code).toBe(0);
    const lines = r.out.split("\n").filter((l) => l.startsWith("["));
    expect(lines[0]).toContain("edge-gateway");
    expect(lines.at(-2)).toContain("media-service");
  });

  it("exits 2 when a gated feed can't be loaded (fail closed)", () => {
    const r = cli(["examples/findings.intel.json", "--kev", "does-not-exist.json", "--fail-on-kev"]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("required exploit intel unavailable: KEV");
  });
});
