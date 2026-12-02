/**
 * Server entry point. Reads configuration from the environment and starts the
 * HTTP API. It fails closed: if VULN_TRIAGE_API_KEY is not set, it refuses to
 * boot rather than serving an unauthenticated endpoint.
 */

import { createApp } from "./api.js";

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

const app = createApp({ apiKey, allowSave });

app.listen(port, () => {
  console.log(`vuln-triage API listening on port ${port}`);
});
