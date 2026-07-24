import { describe, it, expect } from "vitest";
import { parseGenericFindings, parseNpmAudit, ingest } from "../src/ingest.js";

describe("parseGenericFindings", () => {
  it("validates and passes through good findings", () => {
    const out = parseGenericFindings([
      { title: "t", asset: "a", cvssScore: 5 },
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.source).toBe("manual"); // default applied
  });

  it("rejects a finding missing required fields", () => {
    expect(() => parseGenericFindings([{ title: "t" }])).toThrow(/asset/);
  });

  it("rejects non-array input", () => {
    expect(() => parseGenericFindings({})).toThrow(/array/);
  });
});

describe("parseNpmAudit", () => {
  const sample = {
    vulnerabilities: {
      lodash: {
        name: "lodash",
        severity: "high",
        via: [
          {
            title: "Prototype Pollution in lodash",
            cvss: { score: 7.4, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H" },
          },
        ],
      },
      minimist: {
        name: "minimist",
        severity: "moderate",
        via: [],
      },
    },
  };

  it("produces one finding per package and recovers CVSS vectors", () => {
    const out = parseNpmAudit(sample);
    expect(out).toHaveLength(2);
    const lodash = out.find((f) => f.asset === "lodash")!;
    expect(lodash.cvssVector).toContain("CVSS:3.1");
    expect(lodash.source).toBe("npm-audit");
  });

  it("substitutes a score when no vector is present", () => {
    const out = parseNpmAudit(sample);
    const minimist = out.find((f) => f.asset === "minimist")!;
    expect(minimist.cvssScore).toBe(5.0); // moderate → 5.0
  });
});

describe("ingest auto-detection", () => {
  it("detects an npm audit report by its shape", () => {
    const out = ingest({ vulnerabilities: { pkg: { severity: "low", via: [] } } });
    expect(out[0]!.source).toBe("npm-audit");
  });

  it("treats an array as generic findings", () => {
    const out = ingest([{ title: "t", asset: "a" }]);
    expect(out[0]!.source).toBe("manual");
  });
});
