/**
 * HTTP API for the triage service.
 *
 * Exposes:
 *   GET  /health            — liveness probe (no auth)
 *   POST /triage            — submit findings, receive a triaged result (auth)
 *
 * Authentication is a shared API key presented as a Bearer token. This is
 * deliberately simple, but the check is written the right way: the key is read
 * from the environment (never hard-coded), and the comparison is constant-time
 * to avoid leaking the key through timing. Swapping this for JWT or mTLS is a
 * sensible next step.
 */

import express, { type Request, type Response, type NextFunction } from "express";
import { timingSafeEqual } from "node:crypto";
import { ingest } from "./ingest.js";
import { triage } from "./triage.js";
import { enrichResult, renderJson, renderMarkdown } from "./report.js";
import { saveReport } from "./persist.js";

/** Constant-time string comparison that tolerates length differences safely. */
function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/**
 * Auth middleware factory. The expected key is captured at construction time
 * from the environment. If no key is configured the server refuses to start
 * (see server.ts) rather than defaulting to "open".
 */
export function requireApiKey(expectedKey: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const header = req.header("authorization") ?? "";
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match || !match[1] || !safeEqual(match[1], expectedKey)) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}

export interface ApiOptions {
  apiKey: string;
  /** Reject request bodies larger than this (basic DoS hygiene). */
  maxBodyBytes?: number;
}

export function createApp(options: ApiOptions) {
  const app = express();
  app.use(express.json({ limit: options.maxBodyBytes ?? 1_000_000 }));

  // Liveness probe — intentionally unauthenticated so orchestrators can poll it.
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  // Main endpoint: everything past here requires the API key.
  //
  // Query params:
  //   ?format=markdown   return a Markdown report instead of JSON
  //   ?failOn=<score>    include a CI-gate verdict in the report meta
  //   ?save=true         also persist the report under reports/, return the path
  app.post("/triage", requireApiKey(options.apiKey), (req: Request, res: Response) => {
    try {
      const inputFormat = (req.query.inputFormat as string) ?? "auto";
      const wantMarkdown = req.query.format === "markdown";
      const failOn = req.query.failOn !== undefined ? Number(req.query.failOn) : null;
      const wantSave = req.query.save === "true";

      const findings = ingest(req.body, inputFormat as "auto" | "generic" | "npm-audit");
      const report = enrichResult(triage(findings), { failOn });

      if (wantSave) {
        report.meta.savedTo = saveReport(
          wantMarkdown ? renderMarkdown(report) : renderJson(report),
          wantMarkdown ? "md" : "json",
        );
      }

      if (wantMarkdown) {
        res.type("text/markdown").send(renderMarkdown(report));
      } else {
        res.json(report);
      }
    } catch (err) {
      // Validation and parse errors are client errors, not 500s.
      res.status(400).json({ error: (err as Error).message });
    }
  });

  return app;
}
