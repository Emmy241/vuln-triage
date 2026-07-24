# vuln-triage

A small **vulnerability triage and remediation-workflow automation** service, written in **Node.js + TypeScript**.

It ingests security findings from multiple sources, scores them with a from-scratch **CVSS v3.1** implementation, deduplicates and prioritises them by risk, and exposes the result through two interfaces:

- a **CLI** that doubles as a **CI gate** — it fails the build when a finding crosses a risk threshold, and
- an **authenticated HTTP API** for programmatic triage.

The project is intentionally small and readable. It exists to solve one real problem well — turning a noisy stream of raw findings into a prioritised, deduplicated, SLA-tagged queue — rather than to wrap an existing scanner.

---

## Why this exists

Security teams drown in findings. The same issues arrive from every scan, severity is reported inconsistently across tools, and "critical" in one report is "high" in another. Triage is the work of turning that noise into a ranked, deduplicated, policy-tagged list an engineering team can actually act on.

`vuln-triage` automates that step, and makes the risk decision *executable*: dropped into CI, it converts "we shipped a critical vulnerability" from a log line nobody reads into a red build.

## Features

- **CVSS v3.1 base score calculator** implemented directly from the [FIRST specification](https://www.first.org/cvss/v3.1/specification-document) — no external service, fully deterministic, conformance-tested against the official calculator.
- **Normalisation** of findings from different sources into one schema, validated at the boundary with [zod](https://zod.dev/).
- **Ingest adapters** for our own generic JSON and for `npm audit --json`. Adding a new source (HackerOne export, Trivy, Burp) is one function.
- **Deterministic fingerprinting + deduplication** — repeated scans collapse to one entry, keeping the highest score.
- **Severity banding and remediation SLAs** in a single, tunable policy module.
- **CLI CI gate** — `--fail-on <score>` sets a non-zero exit above a threshold.
- **Authenticated API** — Bearer API key, read from the environment, compared in constant time; the server *fails closed* if no key is configured.
- **A CI pipeline that dogfoods the tool**: `npm audit` output is piped through `vuln-triage` itself to gate the build, alongside secret scanning (gitleaks) and SAST (CodeQL).

## Architecture

```
             ingest.ts                 triage.ts
 sources ───────────────►  Finding[] ───────────────►  TriagedFinding[]
 (npm audit, generic,      (validated)   │  score (cvss.ts)      │
  HackerOne, …)                          │  band + SLA (severity)│
                                         │  fingerprint + dedupe │
                                         │  prioritise           │
                                         └───────────────────────┘
                                                   │
                                   ┌───────────────┴───────────────┐
                                   ▼                               ▼
                               cli.ts                          api.ts
                        (report + CI gate)             (POST /triage, auth)
```

Each module has one job:

| File | Responsibility |
|------|----------------|
| `src/cvss.ts` | CVSS v3.1 base-score maths (parse vector → score, spec-accurate roundup) |
| `src/severity.ts` | score → severity band → remediation SLA; risk ordering |
| `src/types.ts` | domain types + the zod schema that validates incoming findings |
| `src/ingest.ts` | source-specific adapters → normalised `Finding[]` |
| `src/triage.ts` | score, fingerprint, deduplicate, prioritise, summarise |
| `src/api.ts` | Express app, API-key auth middleware |
| `src/server.ts` | boot the API from environment config (fails closed) |
| `src/cli.ts` | CLI report + CI gate |

## Getting started

```bash
npm install
npm test            # 22 tests: CVSS conformance, triage, ingest
npm run build       # compile to dist/
```

### CLI

```bash
# Triage a file of findings and fail if anything scores >= 9.0
npx tsx src/cli.ts examples/findings.sample.json --fail-on 9.0

# Gate a dependency audit in one line
npm audit --json | npx tsx src/cli.ts - --format npm-audit --fail-on 7.0

# Auto-save a timestamped JSON + Markdown report into reports/
npx tsx src/cli.ts examples/findings.sample.json --fail-on 9.0 --save

# Write a Markdown report to a specific path (paste into a PR or ticket)
npx tsx src/cli.ts examples/findings.sample.json --out report.md

# Print the Markdown report straight to the terminal
npx tsx src/cli.ts examples/findings.sample.json --markdown
```

CLI options: `--format`, `--fail-on <score>`, `--out <file>` (`.md` → Markdown,
otherwise JSON), `--save` (auto-save both formats to `reports/`), `--markdown`
(print Markdown to stdout).

Example output:

```
Vulnerability Triage Report
===========================
[CRIT] 10.0  auth-service  —  Log4Shell — remote code execution via JNDI lookup  (SLA 7d)
[MED ]  6.1  web-frontend  —  Reflected XSS in search parameter  (SLA 90d)
[MED ]  5.3  api-gateway   —  Verbose error message discloses stack trace  (SLA 90d)
[LOW ]  2.4  edge-lb       —  Outdated TLS cipher suite offered  (SLA 180d)
---------------------------
Total: 4  |  crit 1  high 0  med 2  low 1  |  max score 10.0
```

### API

```bash
export VULN_TRIAGE_API_KEY="a-long-random-string"
npm run build && npm start          # or: npm run dev

curl -s -X POST localhost:3000/triage \
  -H "Authorization: Bearer $VULN_TRIAGE_API_KEY" \
  -H "Content-Type: application/json" \
  -d @examples/findings.sample.json
```

`GET /health` is unauthenticated (for liveness probes); `POST /triage` requires the Bearer key.

`POST /triage` accepts query params:

- `?format=markdown` — return a Markdown report instead of JSON
- `?failOn=<score>` — include a CI-gate verdict (`pass`/`fail`) in the report meta
- `?save=true` — also persist the report under `reports/`, returning the path in `meta.savedTo`

```bash
# Markdown report, gated at 7.0, saved to disk
curl -s -X POST "localhost:3000/triage?format=markdown&failOn=7&save=true" \
  -H "Authorization: Bearer $VULN_TRIAGE_API_KEY" \
  -H "Content-Type: application/json" \
  -d @examples/findings.sample.json
```

Every response is now an **enriched report**: a `meta` block (tool, version, timestamp, gate verdict), a `summary` with per-severity counts and percentages, and the ranked `findings`.

### Docker

```bash
docker build -t vuln-triage .
docker run -e VULN_TRIAGE_API_KEY="a-long-random-string" -p 3000:3000 vuln-triage
```

The image runs as a non-root user and ships only compiled output plus production dependencies.

## Security design notes

A tool that handles security data should model its own. Concretely:

- **Input is validated at the boundary** (zod) before anything touches the pipeline.
- **Auth fails closed** — the server refuses to start without a sufficiently long API key rather than defaulting to open.
- **The API key is compared in constant time** (`crypto.timingSafeEqual`) to avoid a timing side-channel, and is only ever read from the environment.
- **One malformed record cannot break a batch** — a bad CVSS vector falls back rather than throwing.
- **The container runs as non-root** and is built in two stages to keep the runtime image minimal.

## Roadmap (good next steps)

This is a foundation, not a finished product. Natural extensions:

- A **HackerOne ingest adapter** (map report severity + state into `Finding`) and remediation-status tracking.
- **CVSS Temporal and Environmental** metrics on top of the Base implementation.
- **Persistence** (SQLite/MongoDB) so triage state survives across runs, plus a "first seen / last seen" per fingerprint.
- **Ticket sync** — open/close a Jira or GitHub issue per finding, respecting the SLA.
- Swap the API-key auth for **JWT** or **mTLS**.

## License

MIT © Emmanuel Ajayi
