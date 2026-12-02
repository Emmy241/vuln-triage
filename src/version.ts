/**
 * Single source of truth for the tool version: read from package.json at
 * runtime so reports never drift from the published version. package.json sits
 * one level above both src/ (tsx) and dist/ (compiled), so the same relative
 * URL works in development, in the build, and in the Docker image.
 */

import { readFileSync } from "node:fs";

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    return typeof pkg.version === "string" ? pkg.version : "unknown";
  } catch {
    return "unknown";
  }
}

export const VERSION = readVersion();
