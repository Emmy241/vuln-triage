import { describe, it, expect } from "vitest";
import { readFileSync, rmSync, existsSync } from "node:fs";
import { triage } from "../src/triage.js";
import { enrichResult, renderMarkdown, renderJson } from "../src/report.js";
import { saveReport, timestampSlug } from "../src/persist.js";
import type { Finding } from "../src/types.js";

const sample: Finding[] = [
  {
    title: "RCE via JNDI",
    asset: "auth",
    source: "manual",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  },
  { title: "Info leak", asset: "api", source: "manual", cvssScore: 5.0 },
];

describe("enrichResult", () => {
  it("adds meta, a gate verdict and severity percentages", () => {
    const report = enrichResult(triage(sample), { failOn: 7.0 });
    expect(report.meta.tool).toBe("vuln-triage");
    expect(report.meta.gate).toBe("fail"); // 9.8 >= 7.0
    expect(report.meta.generatedAt).toMatch(/\d{4}-\d{2}-\d{2}T/);
    expect(report.summary.bySeverityPercent.critical).toBe(50);
  });

  it("reports a pass when nothing crosses the threshold", () => {
    const report = enrichResult(triage([sample[1]!]), { failOn: 7.0 });
    expect(report.meta.gate).toBe("pass");
  });

  it("uses n/a when no threshold is given", () => {
    const report = enrichResult(triage(sample));
    expect(report.meta.gate).toBe("n/a");
  });
});

describe("renderMarkdown", () => {
  it("produces a report with summary and findings tables", () => {
    const md = renderMarkdown(enrichResult(triage(sample), { failOn: 7.0 }));
    expect(md).toContain("# Vulnerability Triage Report");
    expect(md).toContain("## Summary");
    expect(md).toContain("## Findings");
    expect(md).toContain("RCE via JNDI");
    expect(md).toContain("FAIL");
  });

  it("escapes pipe characters in titles so the table is not broken", () => {
    const md = renderMarkdown(
      enrichResult(triage([{ title: "a | b", asset: "x", source: "manual", cvssScore: 1 }])),
    );
    expect(md).toContain("a \\| b");
  });
});

describe("renderJson", () => {
  it("is valid, parseable, enriched JSON", () => {
    const json = renderJson(enrichResult(triage(sample)));
    const parsed = JSON.parse(json);
    expect(parsed.meta.tool).toBe("vuln-triage");
    expect(parsed.findings).toHaveLength(2);
  });
});

describe("saveReport", () => {
  it("writes a timestamped file and returns its path", () => {
    const dir = "reports-test";
    const path = saveReport("hello", "md", dir);
    expect(existsSync(path)).toBe(true);
    expect(readFileSync(path, "utf8")).toBe("hello");
    expect(path).toMatch(/reports-test\/triage-.*\.md$/);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("timestampSlug", () => {
  it("is filesystem-safe (no colons)", () => {
    expect(timestampSlug(new Date("2026-07-24T21:30:00.123Z"))).not.toContain(":");
  });
});

describe("gate verdicts (fail closed)", () => {
  it("fails the gate when a finding needs review, even below threshold", () => {
    const report = enrichResult(
      triage([{ title: "x", asset: "y", source: "manual", cvssVector: "garbage" }]),
      { failOn: 7.0 },
    );
    expect(report.meta.gate).toBe("fail");
    expect(report.meta.gateReasons.join(" ")).toMatch(/need review/);
  });

  it("refuses an invalid threshold instead of passing", () => {
    expect(() => enrichResult(triage(sample), { failOn: Number.NaN })).toThrow(/threshold/);
    expect(() => enrichResult(triage(sample), { failOn: 42 })).toThrow(/threshold/);
  });

  it("reports the package.json version", () => {
    const pkg = JSON.parse(readFileSync("package.json", "utf8"));
    expect(enrichResult(triage(sample)).meta.version).toBe(pkg.version);
  });
});

import { emptyIntel } from "../src/intel.js";

describe("exploit-intel gates", () => {
  const intel = emptyIntel();
  intel.kev.set("CVE-2021-44228", { cveID: "CVE-2021-44228", dateAdded: "2021-12-10", ransomware: true });
  intel.epss.set("CVE-2021-44228", { epss: 0.94, percentile: 0.999 });
  intel.meta.kev = { source: "file", count: 1 };
  intel.meta.epss = { source: "file", count: 1 };
  const findings: Finding[] = [{ id: "CVE-2021-44228", title: "Log4Shell", asset: "a", source: "m", cvssScore: 5 }];

  it("fails on KEV and EPSS thresholds with reasons", () => {
    const r = enrichResult(triage(findings, { intel }), { failOnKev: true, failOnEpss: 0.5, intel: intel.meta });
    expect(r.meta.gate).toBe("fail");
    expect(r.meta.gateReasons).toEqual([
      "1 finding(s) are known exploited (CISA KEV)",
      "1 finding(s) have EPSS >= 50.0%",
    ]);
  });

  it("passes when nothing crosses the intel thresholds", () => {
    const r = enrichResult(triage(findings), { failOnKev: true, failOnEpss: 0.5 });
    expect(r.meta.gate).toBe("pass");
  });

  it("rejects an EPSS threshold outside 0-1", () => {
    expect(() => enrichResult(triage(findings), { failOnEpss: 50 })).toThrow(/EPSS threshold/);
  });

  it("renders priority, KEV and EPSS columns plus intel provenance", () => {
    const md = renderMarkdown(enrichResult(triage(findings, { intel }), { intel: intel.meta }));
    expect(md).toContain("| Priority |");
    expect(md).toContain("🚨 CVE-2021-44228 (ransomware)");
    expect(md).toContain("94.0%");
    expect(md).toContain("**Exploit intel:**");
  });
});
