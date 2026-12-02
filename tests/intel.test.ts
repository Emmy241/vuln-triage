import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  parseKevCatalog,
  parseEpssCsv,
  parseEpssApi,
  epssBatches,
  loadIntel,
  missingIntel,
  normaliseCve,
  KEV_URL,
  type FetchLike,
} from "../src/intel.js";

const KEV = {
  catalogVersion: "2026.12.01",
  dateReleased: "2026-12-01T00:00:00Z",
  vulnerabilities: [
    { cveID: "CVE-2021-44228", dateAdded: "2021-12-10", dueDate: "2021-12-24", knownRansomwareCampaignUse: "Known" },
    { cveID: "cve-2023-4966", dateAdded: "2023-10-18", knownRansomwareCampaignUse: "Unknown" },
    { cveID: "not-a-cve", dateAdded: "2024-01-01" },
    { dateAdded: "2024-01-01" },
  ],
};

/** Minimal fake fetch: routes by URL prefix, records every URL requested. */
function fakeFetch(routes: Record<string, () => { status: number; body: string }>) {
  const calls: string[] = [];
  const impl: FetchLike = async (url) => {
    calls.push(url);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    if (!key) throw new Error(`no route for ${url}`);
    const r = routes[key]!();
    return { ok: r.status < 400, status: r.status, text: async () => r.body };
  };
  return { impl, calls };
}

const epssBody = (rows: Array<[string, string, string]>) =>
  JSON.stringify({
    status: "OK",
    data: rows.map(([cve, epss, percentile]) => ({ cve, epss, percentile, date: "2026-12-01" })),
  });

describe("normaliseCve", () => {
  it("normalises case and rejects non-CVEs", () => {
    expect(normaliseCve(" cve-2021-44228 ")).toBe("CVE-2021-44228");
    expect(normaliseCve("GHSA-xxxx")).toBeUndefined();
  });
});

describe("parseKevCatalog", () => {
  it("indexes valid entries, flags ransomware, skips malformed ones", () => {
    const kev = parseKevCatalog(KEV);
    expect(kev.entries.size).toBe(2);
    expect(kev.entries.get("CVE-2021-44228")!.ransomware).toBe(true);
    expect(kev.entries.get("CVE-2023-4966")!.ransomware).toBe(false);
    expect(kev.skipped).toBe(2);
    expect(kev.catalogVersion).toBe("2026.12.01");
  });

  it("rejects something that isn't a catalog", () => {
    expect(() => parseKevCatalog({ hello: "world" })).toThrow(/KEV feed/);
    expect(() => parseKevCatalog([])).toThrow(/KEV feed/);
  });
});

describe("parseEpssCsv", () => {
  it("reads FIRST's CSV including the score date comment", () => {
    const csv = [
      "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000",
      "cve,epss,percentile",
      "CVE-2021-44228,0.94358,0.99957",
      "CVE-2020-0001,1.5,0.5", // out of range
      "garbage",
      "",
    ].join("\n");
    const out = parseEpssCsv(csv);
    expect(out.scoreDate).toBe("2026-12-01");
    expect(out.entries.get("CVE-2021-44228")).toEqual({ epss: 0.94358, percentile: 0.99957 });
    expect(out.skipped).toBe(2);
  });
});

describe("parseEpssApi", () => {
  it("parses string-typed scores from the API", () => {
    const out = parseEpssApi(JSON.parse(epssBody([["CVE-2021-44228", "0.943580000", "0.999570000"]])));
    expect(out.entries.get("CVE-2021-44228")!.epss).toBeCloseTo(0.94358);
    expect(out.scoreDate).toBe("2026-12-01");
  });

  it("rejects an unexpected shape", () => {
    expect(() => parseEpssApi({ data: "nope" })).toThrow(/EPSS API/);
  });
});

describe("epssBatches", () => {
  it("keeps each request under 100 CVEs and the URL parameter limit", () => {
    const cves = Array.from({ length: 250 }, (_, i) => `CVE-2024-${String(10000 + i)}`);
    const batches = epssBatches(cves);
    expect(batches.flat()).toEqual(cves);
    for (const b of batches) {
      expect(b.length).toBeLessThanOrEqual(100);
      expect(b.join(",").length).toBeLessThan(2000);
    }
  });
});

describe("loadIntel", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "vt-intel-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("loads local files, including gzipped EPSS", async () => {
    const kevPath = join(dir, "kev.json");
    const epssPath = join(dir, "epss.csv.gz");
    writeFileSync(kevPath, JSON.stringify(KEV));
    writeFileSync(epssPath, gzipSync("cve,epss,percentile\nCVE-2021-44228,0.9,0.99\n"));
    const intel = await loadIntel({ kevFile: kevPath, epssFile: epssPath, cves: [] });
    expect(intel.meta.kev).toMatchObject({ source: "file", count: 2 });
    expect(intel.meta.epss).toMatchObject({ source: "file", count: 1 });
    expect(intel.meta.warnings.join()).toMatch(/skipped 2 malformed KEV/);
  });

  it("warns instead of throwing for a missing file", async () => {
    const intel = await loadIntel({ kevFile: join(dir, "nope.json"), cves: [] });
    expect(intel.meta.kev.source).toBe("none");
    expect(intel.meta.warnings[0]).toMatch(/could not load KEV file/);
  });

  it("fetches live, only asks EPSS for the batch's CVEs, and writes the cache", async () => {
    const { impl, calls } = fakeFetch({
      [KEV_URL]: () => ({ status: 200, body: JSON.stringify(KEV) }),
      "https://api.first.org/": () => ({ status: 200, body: epssBody([["CVE-2021-44228", "0.94", "0.99"]]) }),
    });
    const intel = await loadIntel({
      live: true,
      cacheDir: dir,
      cves: ["CVE-2021-44228", "cve-2021-44228", "junk"],
      fetchImpl: impl,
    });
    expect(intel.meta.kev.source).toBe("live");
    expect(intel.meta.epss.source).toBe("live");
    expect(calls.find((u) => new URL(u).host === "api.first.org")).toContain("cve=CVE-2021-44228&");
    expect(existsSync(join(dir, "kev.json"))).toBe(true);
    expect(readFileSync(join(dir, "epss.csv"), "utf8")).toContain("CVE-2021-44228,0.94,0.99");
  });

  it("falls back to the cache when the network fails", async () => {
    const ok = fakeFetch({
      [KEV_URL]: () => ({ status: 200, body: JSON.stringify(KEV) }),
      "https://api.first.org/": () => ({ status: 200, body: epssBody([["CVE-2021-44228", "0.94", "0.99"]]) }),
    });
    await loadIntel({ live: true, cacheDir: dir, cves: ["CVE-2021-44228"], fetchImpl: ok.impl });

    const down = fakeFetch({
      [KEV_URL]: () => ({ status: 503, body: "" }),
      "https://api.first.org/": () => ({ status: 503, body: "" }),
    });
    const intel = await loadIntel({ live: true, cacheDir: dir, cves: ["CVE-2021-44228"], fetchImpl: down.impl });
    expect(intel.meta.kev.source).toBe("cache");
    expect(intel.meta.epss.source).toBe("cache");
    expect(intel.kev.has("CVE-2021-44228")).toBe(true);
    expect(intel.epss.get("CVE-2021-44228")!.epss).toBe(0.94);
    expect(intel.meta.warnings.join("\n")).toMatch(/live KEV fetch failed: HTTP 503[\s\S]*using cached KEV/);
  });

  it("merges new EPSS scores into the cache across runs", async () => {
    for (const [cve, score] of [["CVE-2021-0001", "0.1"], ["CVE-2021-0002", "0.2"]] as const) {
      const f = fakeFetch({
        [KEV_URL]: () => ({ status: 200, body: JSON.stringify(KEV) }),
        "https://api.first.org/": () => ({ status: 200, body: epssBody([[cve, score, "0.5"]]) }),
      });
      await loadIntel({ live: true, cacheDir: dir, cves: [cve], fetchImpl: f.impl });
    }
    const cached = readFileSync(join(dir, "epss.csv"), "utf8");
    expect(cached).toContain("CVE-2021-0001,0.1,0.5");
    expect(cached).toContain("CVE-2021-0002,0.2,0.5");
  });

  it("reports nothing loaded when live fails and there is no cache", async () => {
    const down = fakeFetch({});
    const intel = await loadIntel({ live: true, cves: ["CVE-2021-44228"], fetchImpl: down.impl });
    expect(missingIntel(intel, { kev: true, epss: true })).toEqual(["KEV", "EPSS"]);
  });

  it("treats a hostile/garbage feed as unavailable, not as an empty catalog", async () => {
    const bad = fakeFetch({
      [KEV_URL]: () => ({ status: 200, body: "<html>captive portal</html>" }),
      "https://api.first.org/": () => ({ status: 200, body: JSON.stringify({ data: [{ cve: 1 }] }) }),
    });
    const intel = await loadIntel({ live: true, cves: ["CVE-2021-44228"], fetchImpl: bad.impl });
    expect(intel.meta.kev.source).toBe("none");
    expect(intel.meta.epss.source).toBe("none");
  });
});
