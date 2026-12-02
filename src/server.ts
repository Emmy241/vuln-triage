/**
 * Server entry point. Reads configuration from the environment and starts the
 * HTTP API. It fails closed: if VULN_TRIAGE_API_KEY is not set, it refuses to
 * boot rather than serving an unauthenticated endpoint.
 */

import { createApp } from "./api.js";
import { loadIntel, type ThreatIntel } from "./intel.js";

const apiKey = process.env.VULN_TRIAGE_API_KEY;
const port = Number(process.env.PORT || 3000);
const allowSave = process.env.VULN_TRIAGE_ALLOW_SAVE === "true";

if (!apiKey || apiKey.length < 16) {
  console.error(
    "Refusing to start: set VULN_TRIAGE_API_KEY to a strong value (>= 16 chars).",
  );
  process.exit(1);
}

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error(`Refusing to start: PORT must be an integer from 1 to 65535.`);
  process.exit(1);
}

// Optional exploit intel from local files (refresh by restarting with new files).
const kevFile = process.env.VULN_TRIAGE_KEV_FILE;
const epssFile = process.env.VULN_TRIAGE_EPSS_FILE;
let intel: ThreatIntel | undefined;
if (kevFile || epssFile) {
  intel = await loadIntel({
    ...(kevFile ? { kevFile } : {}),
    ...(epssFile ? { epssFile } : {}),
    cves: [],
  });
  for (const w of intel.meta.warnings) console.error(`intel: ${w}`);
  // A configured feed that failed to load is a misconfiguration: fail closed.
  if ((kevFile && intel.meta.kev.source === "none") || (epssFile && intel.meta.epss.source === "none")) {
    console.error("Refusing to start: configured exploit intel could not be loaded.");
    process.exit(1);
  }
  console.log(
    `intel loaded: KEV ${intel.meta.kev.count} CVEs, EPSS ${intel.meta.epss.count} CVEs`,
  );
}

const app = createApp({ apiKey, allowSave, ...(intel ? { intel } : {}) });

app.listen(port, () => {
  console.log(`vuln-triage API listening on port ${port}`);
});
