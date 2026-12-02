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

describe("parseNpmAudit — scoring safety", () => {
  it("treats cvss.score 0 as 'no CVSS data', not as harmless", () => {
    // Real npm output for advisories without CVSS: score 0, vectorString null.
    const out = parseNpmAudit({
      vulnerabilities: {
        lodash: {
          severity: "critical",
          via: [{ source: 1, title: "Prototype Pollution", cvss: { score: 0, vectorString: null } }],
        },
      },
    });
    expect(out[0]!.cvssScore).toBe(9.5);
    expect(out[0]!.cvssVector).toBeUndefined();
  });

  it("keeps the worst advisory, not the last one", () => {
    const out = parseNpmAudit({
      vulnerabilities: {
        pkg: {
          severity: "critical",
          via: [
            { source: 1, title: "Bad one", cvss: { score: 9.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
            { source: 2, title: "Minor one", cvss: { score: 3.1, vectorString: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N" } },
          ],
        },
      },
    });
    expect(out[0]!.title).toBe("Bad one");
    expect(out[0]!.id).toBe("npm-advisory-1");
    expect(out[0]!.cvssScore).toBe(9.8);
  });

  it("never scores a package below npm's own package-level severity", () => {
    const out = parseNpmAudit({
      vulnerabilities: {
        pkg: { severity: "high", via: [{ title: "x", cvss: { score: 2.0 } }, "some-dep"] },
      },
    });
    expect(out[0]!.cvssScore).toBe(7.5);
    expect(out[0]!.cvssVector).toBeUndefined();
  });

  it("labels transitive-only findings with the dependency they come through", () => {
    const out = parseNpmAudit({
      vulnerabilities: { parent: { severity: "high", via: ["child-a", "child-b"] } },
    });
    expect(out[0]!.title).toBe("Vulnerable dependency in parent (via child-a, child-b)");
    expect(out[0]!.cvssScore).toBe(7.5);
  });

  it("rejects non-object input", () => {
    expect(() => parseNpmAudit([])).toThrow(/npm audit/);
  });
});

describe("parseNpmAudit — malformed advisory vectors", () => {
  it("drops an unscoreable vector and keeps the severity-based score", () => {
    const out = parseNpmAudit({
      vulnerabilities: { pkg: { severity: "high", via: [{ title: "x", cvss: { score: 0, vectorString: "CVSS:3.1/AV:N" } }] } },
    });
    expect(out[0]!.cvssVector).toBeUndefined();
    expect(out[0]!.cvssScore).toBe(7.5);
  });
});
