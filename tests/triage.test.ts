import { describe, it, expect } from "vitest";
import { triage, resolveScore, fingerprint, deduplicate, enrich } from "../src/triage.js";
import type { Finding } from "../src/types.js";

describe("resolveScore", () => {
  it("prefers a CVSS vector over a raw score", () => {
    const f: Finding = {
      title: "x",
      asset: "y",
      source: "manual",
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      cvssScore: 1.0,
    };
    expect(resolveScore(f)).toBe(9.8);
  });

  it("falls back to the raw score when the vector is malformed", () => {
    const f: Finding = {
      title: "x",
      asset: "y",
      source: "manual",
      cvssVector: "not-a-vector",
      cvssScore: 5.5,
    };
    expect(resolveScore(f)).toBe(5.5);
  });

  it("returns 0 for an unscored finding", () => {
    expect(resolveScore({ title: "x", asset: "y", source: "manual" })).toBe(0);
  });
});

describe("fingerprint + deduplicate", () => {
  it("collapses duplicates and keeps the highest score", () => {
    const base: Finding = { title: "SQL injection", asset: "api", source: "manual" };
    const low = enrich({ ...base, cvssScore: 4.0 });
    const high = enrich({ ...base, cvssScore: 9.1 });
    const deduped = deduplicate([low, high]);
    expect(deduped).toHaveLength(1);
    expect(deduped[0]!.score).toBe(9.1);
  });

  it("treats different assets as distinct", () => {
    const a = fingerprint({ title: "t", asset: "a", source: "manual" });
    const b = fingerprint({ title: "t", asset: "b", source: "manual" });
    expect(a).not.toBe(b);
  });
});

describe("triage pipeline", () => {
  it("scores, bands, sorts and summarises", () => {
    const findings: Finding[] = [
      { title: "info leak", asset: "svc-a", source: "manual", cvssScore: 5.0 },
      {
        title: "RCE",
        asset: "svc-b",
        source: "manual",
        cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      },
      { title: "cosmetic", asset: "svc-c", source: "manual", cvssScore: 1.0 },
    ];
    const { findings: out, summary } = triage(findings);

    // Highest risk first.
    expect(out[0]!.title).toBe("RCE");
    expect(out[0]!.severity).toBe("critical");
    expect(out[0]!.remediationSlaDays).toBe(7);

    expect(summary.total).toBe(3);
    expect(summary.maxScore).toBe(9.8);
    expect(summary.bySeverity.critical).toBe(1);
    expect(summary.bySeverity.medium).toBe(1);
    expect(summary.bySeverity.low).toBe(1);
  });
});

describe("unscoreable vectors (fail closed)", () => {
  const broken: Finding = {
    title: "RCE",
    asset: "svc",
    source: "manual",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", // missing A
  };

  it("flags a broken vector with no fallback score for review", () => {
    const f = enrich(broken);
    expect(f.needsReview).toBe(true);
    expect(f.scoringError).toMatch(/missing required metric "A"/);
  });

  it("does not flag review when a numeric fallback exists, but records the error", () => {
    const f = enrich({ ...broken, cvssScore: 8.0 });
    expect(f.needsReview).toBe(false);
    expect(f.score).toBe(8.0);
    expect(f.scoringError).toBeDefined();
  });

  it("sorts needs-review findings first and counts them", () => {
    const { findings, summary } = triage([
      { title: "known", asset: "a", source: "manual", cvssScore: 9.9 },
      broken,
    ]);
    expect(findings[0]!.title).toBe("RCE");
    expect(summary.needsReview).toBe(1);
  });

  it("flags invalid metric values too", () => {
    const f = enrich({ ...broken, cvssVector: "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" });
    expect(f.needsReview).toBe(true);
  });
});
