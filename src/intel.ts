/**
 * Exploit intelligence: CISA KEV + FIRST EPSS.
 *
 * CVSS says how bad a vulnerability *could* be. These two feeds say whether it
 * is actually being exploited:
 *
 *   - CISA KEV  — vulnerabilities with confirmed exploitation in the wild.
 *   - FIRST EPSS — modelled probability (0-1) of exploitation in the next 30 days.
 *
 * Intel can come from local files (offline / air-gapped CI), from the live
 * feeds, or from a cache directory that live fetches write to and fall back on
 * when the network is unavailable.
 *
 * Both feeds are external input, so they are treated like any other untrusted
 * data: validated with zod, size-limited, and fetched with a timeout. A bad or
 * unreachable feed degrades to "no intel" with a warning — it never crashes the
 * pipeline.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { z } from "zod";

export const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const EPSS_API_URL = "https://api.first.org/data/v1/epss";

/** FIRST caps the `cve` query parameter at 2000 characters. */
const EPSS_MAX_PARAM_CHARS = 1900;
/** Refuse absurdly large feed bodies (the full KEV catalog is a few MB). */
const MAX_FEED_BYTES = 50 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 15_000;

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

/** Normalise a CVE id, or return undefined if it is not one. */
export function normaliseCve(value: string): string | undefined {
  const v = value.trim().toUpperCase();
  return CVE_RE.test(v) ? v : undefined;
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface KevEntry {
  cveID: string;
  dateAdded: string;
  dueDate?: string;
  /** True when CISA marks the CVE as used in ransomware campaigns. */
  ransomware: boolean;
  vulnerabilityName?: string;
}

export interface EpssEntry {
  /** Probability of exploitation in the next 30 days, 0-1. */
  epss: number;
  /** Percentile of this score among all scored CVEs, 0-1. */
  percentile: number;
}

export type IntelSource = "file" | "live" | "cache" | "none";

export interface IntelMeta {
  kev: { source: IntelSource; catalogVersion?: string; dateReleased?: string; count: number };
  epss: { source: IntelSource; scoreDate?: string; count: number };
  /** Non-fatal problems (feed unreachable, stale cache, skipped records). */
  warnings: string[];
}

export interface ThreatIntel {
  kev: Map<string, KevEntry>;
  epss: Map<string, EpssEntry>;
  meta: IntelMeta;
}

export function emptyIntel(): ThreatIntel {
  return {
    kev: new Map(),
    epss: new Map(),
    meta: {
      kev: { source: "none", count: 0 },
      epss: { source: "none", count: 0 },
      warnings: [],
    },
  };
}

// ---------------------------------------------------------------------------
// KEV parsing
// ---------------------------------------------------------------------------

const KevEntrySchema = z.object({
  cveID: z.string(),
  dateAdded: z.string(),
  dueDate: z.string().optional(),
  knownRansomwareCampaignUse: z.string().optional(),
  vulnerabilityName: z.string().optional(),
});

const KevCatalogSchema = z.object({
  catalogVersion: z.string().optional(),
  dateReleased: z.string().optional(),
  vulnerabilities: z.array(z.unknown()),
});

export interface ParsedKev {
  entries: Map<string, KevEntry>;
  catalogVersion?: string;
  dateReleased?: string;
  skipped: number;
}

/** Validate a KEV catalog (CISA's JSON format). Malformed entries are skipped, not fatal. */
export function parseKevCatalog(raw: unknown): ParsedKev {
  const top = KevCatalogSchema.safeParse(raw);
  if (!top.success) {
    throw new Error("KEV feed is not a valid catalog (expected a `vulnerabilities` array)");
  }
  const entries = new Map<string, KevEntry>();
  let skipped = 0;
  for (const item of top.data.vulnerabilities) {
    const r = KevEntrySchema.safeParse(item);
    const cve = r.success ? normaliseCve(r.data.cveID) : undefined;
    if (!r.success || !cve) {
      skipped++;
      continue;
    }
    entries.set(cve, {
      cveID: cve,
      dateAdded: r.data.dateAdded,
      ...(r.data.dueDate ? { dueDate: r.data.dueDate } : {}),
      ransomware: r.data.knownRansomwareCampaignUse?.toLowerCase() === "known",
      ...(r.data.vulnerabilityName ? { vulnerabilityName: r.data.vulnerabilityName } : {}),
    });
  }
  return {
    entries,
    ...(top.data.catalogVersion ? { catalogVersion: top.data.catalogVersion } : {}),
    ...(top.data.dateReleased ? { dateReleased: top.data.dateReleased } : {}),
    skipped,
  };
}

/** Serialise parsed KEV back into CISA's shape (used for the cache). */
export function serialiseKev(kev: ParsedKev): string {
  return JSON.stringify({
    catalogVersion: kev.catalogVersion,
    dateReleased: kev.dateReleased,
    vulnerabilities: [...kev.entries.values()].map((e) => ({
      cveID: e.cveID,
      dateAdded: e.dateAdded,
      dueDate: e.dueDate,
      knownRansomwareCampaignUse: e.ransomware ? "Known" : "Unknown",
      vulnerabilityName: e.vulnerabilityName,
    })),
  });
}

// ---------------------------------------------------------------------------
// EPSS parsing
// ---------------------------------------------------------------------------

export interface ParsedEpss {
  entries: Map<string, EpssEntry>;
  scoreDate?: string;
  skipped: number;
}

function probability(value: unknown): number | undefined {
  const n = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : undefined;
}

/**
 * Parse FIRST's EPSS CSV (the daily `epss_scores-*.csv` download, or our cache):
 *
 *   #model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000
 *   cve,epss,percentile
 *   CVE-2021-44228,0.94358,0.99957
 */
export function parseEpssCsv(text: string): ParsedEpss {
  const entries = new Map<string, EpssEntry>();
  let scoreDate: string | undefined;
  let skipped = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("#")) {
      const m = line.match(/score_date:([0-9]{4}-[0-9]{2}-[0-9]{2})/);
      if (m) scoreDate = m[1];
      continue;
    }
    const [cveRaw, epssRaw, pctRaw] = line.split(",");
    if (cveRaw?.toLowerCase() === "cve") continue; // header
    const cve = cveRaw ? normaliseCve(cveRaw) : undefined;
    const epss = probability(epssRaw);
    const percentile = probability(pctRaw);
    if (!cve || epss === undefined || percentile === undefined) {
      skipped++;
      continue;
    }
    entries.set(cve, { epss, percentile });
  }
  return { entries, ...(scoreDate ? { scoreDate } : {}), skipped };
}

export function serialiseEpssCsv(epss: ParsedEpss): string {
  const lines = [`#source:vuln-triage-cache,score_date:${epss.scoreDate ?? "unknown"}`];
  lines.push("cve,epss,percentile");
  for (const [cve, e] of [...epss.entries].sort(([a], [b]) => a.localeCompare(b))) {
    lines.push(`${cve},${e.epss},${e.percentile}`);
  }
  return lines.join("\n") + "\n";
}

const EpssApiSchema = z.object({
  data: z.array(
    z.object({
      cve: z.string(),
      epss: z.union([z.string(), z.number()]),
      percentile: z.union([z.string(), z.number()]),
      date: z.string().optional(),
    }),
  ),
});

/** Parse one page of the FIRST EPSS API response. */
export function parseEpssApi(raw: unknown): ParsedEpss {
  const r = EpssApiSchema.safeParse(raw);
  if (!r.success) throw new Error("EPSS API response is not in the expected format");
  const entries = new Map<string, EpssEntry>();
  let scoreDate: string | undefined;
  let skipped = 0;
  for (const row of r.data.data) {
    const cve = normaliseCve(row.cve);
    const epss = probability(row.epss);
    const percentile = probability(row.percentile);
    if (!cve || epss === undefined || percentile === undefined) {
      skipped++;
      continue;
    }
    entries.set(cve, { epss, percentile });
    if (row.date) scoreDate = row.date;
  }
  return { entries, ...(scoreDate ? { scoreDate } : {}), skipped };
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/** Read a file, transparently gunzipping `.gz` (or gzip-magic) content. */
function readMaybeGzip(path: string): string {
  const buf = readFileSync(path);
  const isGzip = buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b;
  return (isGzip ? gunzipSync(buf, { maxOutputLength: MAX_FEED_BYTES }) : buf).toString("utf8");
}

export function loadKevFile(path: string): ParsedKev {
  return parseKevCatalog(JSON.parse(readMaybeGzip(path)));
}

export function loadEpssFile(path: string): ParsedEpss {
  return parseEpssCsv(readMaybeGzip(path));
}

// ---------------------------------------------------------------------------
// Live fetch
// ---------------------------------------------------------------------------

export type FetchLike = (url: string, init?: { signal?: AbortSignal; headers?: Record<string, string> }) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
}>;

async function fetchJson(url: string, fetchImpl: FetchLike, timeoutMs: number): Promise<unknown> {
  const res = await fetchImpl(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { accept: "application/json" },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  const body = await res.text();
  if (body.length > MAX_FEED_BYTES) throw new Error(`response from ${new URL(url).host} is too large`);
  return JSON.parse(body);
}

export async function fetchKev(
  fetchImpl: FetchLike = fetch as unknown as FetchLike,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<ParsedKev> {
  return parseKevCatalog(await fetchJson(KEV_URL, fetchImpl, timeoutMs));
}

/** Split CVEs into batches that fit FIRST's query-parameter limit. */
export function epssBatches(cves: string[]): string[][] {
  const batches: string[][] = [];
  let current: string[] = [];
  let length = 0;
  for (const cve of cves) {
    if (current.length > 0 && (length + cve.length + 1 > EPSS_MAX_PARAM_CHARS || current.length >= 100)) {
      batches.push(current);
      current = [];
      length = 0;
    }
    current.push(cve);
    length += cve.length + 1;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}

/** Fetch EPSS scores for just the CVEs we have (not the whole 300k-row feed). */
export async function fetchEpss(
  cves: string[],
  fetchImpl: FetchLike = fetch as unknown as FetchLike,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<ParsedEpss> {
  const merged: ParsedEpss = { entries: new Map(), skipped: 0 };
  for (const batch of epssBatches(cves)) {
    const url = `${EPSS_API_URL}?cve=${batch.join(",")}&limit=${batch.length}`;
    const page = parseEpssApi(await fetchJson(url, fetchImpl, timeoutMs));
    for (const [k, v] of page.entries) merged.entries.set(k, v);
    merged.skipped += page.skipped;
    if (page.scoreDate) merged.scoreDate = page.scoreDate;
  }
  return merged;
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

export interface LoadIntelOptions {
  /** Local KEV JSON file (CISA format, optionally gzipped). */
  kevFile?: string;
  /** Local EPSS CSV file (FIRST format, optionally gzipped). */
  epssFile?: string;
  /** Fetch live feeds for anything not supplied as a file. */
  live?: boolean;
  /** Directory for caching live results, and falling back to when offline. */
  cacheDir?: string;
  /** CVEs present in the batch — EPSS is only fetched for these. */
  cves: string[];
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}

const KEV_CACHE = "kev.json";
const EPSS_CACHE = "epss.csv";

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Assemble threat intel from files, live feeds and/or cache.
 *
 * Precedence per feed: explicit file > live fetch > cache. Live results are
 * written to the cache; if a live fetch fails, the cache is used with a
 * warning. Nothing here throws for an unavailable feed — callers decide via
 * `meta` whether missing intel is acceptable (see `--require-intel`).
 */
export async function loadIntel(opts: LoadIntelOptions): Promise<ThreatIntel> {
  const intel = emptyIntel();
  const { warnings } = intel.meta;
  const fetchImpl = opts.fetchImpl ?? (fetch as unknown as FetchLike);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const cves = [...new Set(opts.cves.map(normaliseCve).filter((c): c is string => !!c))];

  const cachePath = (name: string) => (opts.cacheDir ? join(opts.cacheDir, name) : undefined);
  const writeCache = (name: string, content: string) => {
    const p = cachePath(name);
    if (!p) return;
    try {
      mkdirSync(opts.cacheDir!, { recursive: true });
      writeFileSync(p, content, "utf8");
    } catch (err) {
      warnings.push(`could not write intel cache ${p}: ${errMsg(err)}`);
    }
  };

  // ---- KEV ----
  let kev: ParsedKev | undefined;
  let kevSource: IntelSource = "none";
  if (opts.kevFile) {
    try {
      kev = loadKevFile(opts.kevFile);
      kevSource = "file";
    } catch (err) {
      warnings.push(`could not load KEV file ${opts.kevFile}: ${errMsg(err)}`);
    }
  } else {
    if (opts.live) {
      try {
        kev = await fetchKev(fetchImpl, timeoutMs);
        kevSource = "live";
        writeCache(KEV_CACHE, serialiseKev(kev));
      } catch (err) {
        warnings.push(`live KEV fetch failed: ${errMsg(err)}`);
      }
    }
    const cached = cachePath(KEV_CACHE);
    if (!kev && cached && existsSync(cached)) {
      try {
        kev = loadKevFile(cached);
        kevSource = "cache";
        if (opts.live) warnings.push(`using cached KEV catalog (released ${kev.dateReleased ?? "unknown"})`);
      } catch (err) {
        warnings.push(`KEV cache unreadable: ${errMsg(err)}`);
      }
    }
  }
  if (kev) {
    intel.kev = kev.entries;
    if (kev.skipped > 0) warnings.push(`skipped ${kev.skipped} malformed KEV record(s)`);
    intel.meta.kev = {
      source: kevSource,
      ...(kev.catalogVersion ? { catalogVersion: kev.catalogVersion } : {}),
      ...(kev.dateReleased ? { dateReleased: kev.dateReleased } : {}),
      count: kev.entries.size,
    };
  }

  // ---- EPSS ----
  let epss: ParsedEpss | undefined;
  let epssSource: IntelSource = "none";
  if (opts.epssFile) {
    try {
      epss = loadEpssFile(opts.epssFile);
      epssSource = "file";
    } catch (err) {
      warnings.push(`could not load EPSS file ${opts.epssFile}: ${errMsg(err)}`);
    }
  } else {
    const cached = cachePath(EPSS_CACHE);
    let cache: ParsedEpss | undefined;
    if (cached && existsSync(cached)) {
      try {
        cache = loadEpssFile(cached);
      } catch (err) {
        warnings.push(`EPSS cache unreadable: ${errMsg(err)}`);
      }
    }
    if (opts.live) {
      if (cves.length === 0) {
        epss = { entries: new Map(), skipped: 0 };
        epssSource = "live";
      } else {
        try {
          const fresh = await fetchEpss(cves, fetchImpl, timeoutMs);
          epssSource = "live";
          // Merge into the cache so it accumulates scores across runs.
          const merged: ParsedEpss = {
            entries: new Map([...(cache?.entries ?? []), ...fresh.entries]),
            ...(fresh.scoreDate ?? cache?.scoreDate
              ? { scoreDate: (fresh.scoreDate ?? cache?.scoreDate)! }
              : {}),
            skipped: fresh.skipped,
          };
          writeCache(EPSS_CACHE, serialiseEpssCsv(merged));
          epss = fresh;
        } catch (err) {
          warnings.push(`live EPSS fetch failed: ${errMsg(err)}`);
        }
      }
    }
    if (!epss && cache) {
      epss = cache;
      epssSource = "cache";
      if (opts.live) warnings.push(`using cached EPSS scores (scored ${cache.scoreDate ?? "unknown"})`);
    }
  }
  if (epss) {
    intel.epss = epss.entries;
    if (epss.skipped > 0) warnings.push(`skipped ${epss.skipped} malformed EPSS record(s)`);
    intel.meta.epss = {
      source: epssSource,
      ...(epss.scoreDate ? { scoreDate: epss.scoreDate } : {}),
      count: epss.entries.size,
    };
  }

  return intel;
}

/** Whether any intel was requested but could not be obtained. */
export function missingIntel(intel: ThreatIntel, requested: { kev: boolean; epss: boolean }): string[] {
  const missing: string[] = [];
  if (requested.kev && intel.meta.kev.source === "none") missing.push("KEV");
  if (requested.epss && intel.meta.epss.source === "none") missing.push("EPSS");
  return missing;
}
