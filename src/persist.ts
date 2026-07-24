/**
 * Persistence helper. Writes a report to a file, creating the target directory
 * if needed, and returns the path written. Filenames are timestamped so that
 * successive runs never clobber one another — you get an audit trail of triage
 * runs rather than a single overwritten file.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";

/** Filesystem-safe timestamp, e.g. 2026-07-24T21-30-00-123Z. */
export function timestampSlug(date = new Date()): string {
  return date.toISOString().replace(/:/g, "-").replace(/\..+/, (m) => m.replace(".", "-"));
}

/** Write content to an explicit path, creating parent directories as needed. */
export function writeToPath(path: string, content: string): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content, "utf8");
  return path;
}

/**
 * Auto-save into a reports directory with a timestamped name.
 * Returns the path written, e.g. reports/triage-2026-07-24T21-30-00-000Z.md
 */
export function saveReport(
  content: string,
  ext: "json" | "md",
  dir = "reports",
): string {
  const path = join(dir, `triage-${timestampSlug()}.${ext}`);
  return writeToPath(path, content);
}
