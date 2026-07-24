/**
 * Server entry point. Reads configuration from the environment and starts the
 * HTTP API. It fails closed: if VULN_TRIAGE_API_KEY is not set, it refuses to
 * boot rather than serving an unauthenticated endpoint.
 */

import { createApp } from "./api.js";

const apiKey = process.env.VULN_TRIAGE_API_KEY;
const port = Number(process.env.PORT ?? 3001);

if (!apiKey || apiKey.length < 16) {
  console.error(
    "Refusing to start: set VULN_TRIAGE_API_KEY to a strong value (>= 16 chars).",
  );
  process.exit(1);
}

const app = createApp({ apiKey });

app.listen(port, () => {
  console.log(`vuln-triage API listening on port ${port}`);
});
