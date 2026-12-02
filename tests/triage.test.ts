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

import { extractCves, priorityFor, collectCves } from "../src/triage.js";
import { emptyIntel, type ThreatIntel } from "../src/intel.js";

function intelWith(kev: string[], epss: Record<string, number>): ThreatIntel {
  const intel = emptyIntel();
  for (const cve of kev) intel.kev.set(cve, { cveID: cve, dateAdded: "2024-01-01", ransomware: false });
  for (const [cve, p] of Object.entries(epss)) intel.epss.set(cve, { epss: p, percentile: 0.9 });
  intel.meta.kev = { source: "file", count: kev.length };
  intel.meta.epss = { source: "file", count: Object.keys(epss).length };
  return intel;
}

describe("extractCves", () => {
  it("collects CVEs from cves, id, title and description, normalised and deduped", () => {
    expect(
      extractCves({
        title: "Fix cve-2021-44228 and CVE-2021-45046",
        asset: "a",
        source: "manual",
        id: "CVE-2021-44228",
        description: "see also CVE-2022-22965",
        cves: ["CVE-2023-4966"],
      }),
    ).toEqual(["CVE-2021-44228", "CVE-2021-45046", "CVE-2022-22965", "CVE-2023-4966"]);
  });

  it("collectCves covers a whole batch", () => {
    expect(
      collectCves([
        { title: "CVE-2021-1", asset: "a", source: "m" },
        { title: "x", asset: "b", source: "m", id: "CVE-2021-0001" },
      ]),
    ).toEqual(["CVE-2021-0001"]);
  });
});

describe("priorityFor", () => {
  it("ranks KEV > likely-exploited/critical > high > rest", () => {
    const kev = { cve: "CVE-1", dateAdded: "x", ransomware: false };
    expect(priorityFor("low", kev, undefined)).toBe("P1");
    expect(priorityFor("medium", undefined, { cve: "c", score: 0.2, percentile: 0.9 })).toBe("P2");
    expect(priorityFor("critical", undefined, undefined)).toBe("P2");
    expect(priorityFor("high", undefined, { cve: "c", score: 0.01, percentile: 0.5 })).toBe("P3");
    expect(priorityFor("medium", undefined, { cve: "c", score: 0.2, percentile: 0.9 }, 0.5)).toBe("P4");
  });
});

describe("exploit-aware triage", () => {
  const findings: Finding[] = [
    {
      id: "CVE-2024-0001",
      title: "critical but never exploited",
      asset: "a",
      source: "m",
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    { id: "CVE-2023-4966", title: "high, in KEV", asset: "b", source: "m", cvssScore: 7.5 },
    { id: "CVE-2024-0002", title: "medium, likely exploited", asset: "c", source: "m", cvssScore: 5.4 },
  ];
  const intel = intelWith(["CVE-2023-4966"], { "CVE-2023-4966": 0.9, "CVE-2024-0001": 0.0004, "CVE-2024-0002": 0.35 });

  it("ranks real-world exploitation above theoretical severity", () => {
    const { findings: out, summary } = triage(findings, { intel });
    expect(out.map((f) => f.title)).toEqual([
      "high, in KEV",
      "medium, likely exploited",
      "critical but never exploited",
    ]);
    expect(out[0]!.priority).toBe("P1");
    expect(out[0]!.kev?.cve).toBe("CVE-2023-4966");
    expect(summary.kev).toBe(1);
    expect(summary.maxEpss).toBe(0.9);
    expect(summary.byPriority).toEqual({ P1: 1, P2: 2, P3: 0, P4: 0 });
  });

  it("tightens SLAs for exploited and likely-exploited findings", () => {
    const { findings: out } = triage(findings, { intel });
    const by = Object.fromEntries(out.map((f) => [f.title, f.remediationSlaDays]));
    expect(by["high, in KEV"]).toBe(7); // band SLA 30 → KEV cap 7
    expect(by["medium, likely exploited"]).toBe(30); // band SLA 90 → EPSS cap 30
    expect(by["critical but never exploited"]).toBe(7); // unchanged band SLA
  });

  it("behaves exactly as before when no intel is supplied", () => {
    const { findings: out } = triage(findings);
    expect(out.map((f) => f.score)).toEqual([9.8, 7.5, 5.4]);
    expect(out.every((f) => f.kev === undefined && f.epss === undefined)).toBe(true);
  });

  it("deduplicates to the riskiest instance, not just the highest score", () => {
    const dupes: Finding[] = [
      { title: "same", asset: "x", source: "m", cvssScore: 8.0 },
      { title: "same", asset: "x", source: "m", cvssScore: 6.0, cves: ["CVE-2023-4966"] },
    ];
    const { findings: out } = triage(dupes, { intel });
    expect(out).toHaveLength(1);
    expect(out[0]!.priority).toBe("P1");
  });
});
