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
import { isInputFormat, parseThreshold, parseProbability } from "./args.js";
import type { ThreatIntel } from "./intel.js";

/** A client error whose message is safe to return in the response body. */
class BadRequest extends Error {}

/** Read a single string query param, rejecting repeated params (?a=1&a=2). */
function queryParam(req: Request, name: string): string | undefined {
  const v = req.query[name];
  if (v === undefined) return undefined;
  if (typeof v !== "string") throw new BadRequest(`Query param "${name}" must be given once`);
  return v;
}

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
  /**
   * Allow `?save=true` to write reports to the server's disk. Off by default:
   * any client holding the key could otherwise fill the disk.
   */
  allowSave?: boolean;
  /**
   * Exploit intel (CISA KEV + FIRST EPSS) loaded at startup from local files.
   * The API never fetches feeds per request: that would add latency and make
   * every request depend on third-party availability.
   */
  intel?: ThreatIntel;
}

export function createApp(options: ApiOptions) {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: options.maxBodyBytes ?? 1_000_000 }));

  // Liveness probe — intentionally unauthenticated so orchestrators can poll it.
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  const hasKev = (options.intel?.meta.kev.source ?? "none") !== "none";
  const hasEpss = (options.intel?.meta.epss.source ?? "none") !== "none";

  // Main endpoint: everything past here requires the API key.
  //
  // Query params:
  //   ?format=markdown   return a Markdown report instead of JSON
  //   ?failOn=<score>    include a CI-gate verdict in the report meta
  //   ?save=true         also persist the report under reports/, return the path
  //   ?failOnKev=true    gate on any CISA KEV-listed finding (needs KEV intel)
  //   ?failOnEpss=<0-1>  gate on any finding with EPSS >= value (needs EPSS intel)
  //   ?epssThreshold=<0-1>  EPSS at/above which a finding is P2 (default 0.1)
  app.post("/triage", requireApiKey(options.apiKey), (req: Request, res: Response) => {
    try {
      const inputFormat = queryParam(req, "inputFormat") ?? "auto";
      if (!isInputFormat(inputFormat)) {
        throw new BadRequest(`inputFormat must be one of auto, generic, npm-audit`);
      }
      const format = queryParam(req, "format") ?? "json";
      if (format !== "json" && format !== "markdown") {
        throw new BadRequest(`format must be "json" or "markdown"`);
      }
      const wantMarkdown = format === "markdown";

      // A bad threshold is rejected, never treated as "no gate".
      const failOnRaw = queryParam(req, "failOn");
      let failOn: number | null = null;
      if (failOnRaw !== undefined) {
        try {
          failOn = parseThreshold(failOnRaw, "failOn");
        } catch (err) {
          throw new BadRequest((err as Error).message);
        }
      }

      const failOnKevRaw = queryParam(req, "failOnKev");
      if (failOnKevRaw !== undefined && failOnKevRaw !== "true" && failOnKevRaw !== "false") {
        throw new BadRequest(`failOnKev must be "true" or "false"`);
      }
      const failOnKev = failOnKevRaw === "true";
      const probabilityParam = (name: string): number | null => {
        const raw = queryParam(req, name);
        if (raw === undefined) return null;
        try {
          return parseProbability(raw, name);
        } catch (err) {
          throw new BadRequest((err as Error).message);
        }
      };
      const failOnEpss = probabilityParam("failOnEpss");
      const epssThreshold = probabilityParam("epssThreshold");

      // Fail closed: an exploit-intel gate the server can't evaluate is an error, not a pass.
      if ((failOnKev && !hasKev) || (failOnEpss !== null && !hasEpss)) {
        res.status(503).json({
          error: `exploit intel not configured on this server (${[
            failOnKev && !hasKev ? "KEV" : "",
            failOnEpss !== null && !hasEpss ? "EPSS" : "",
          ]
            .filter(Boolean)
            .join(", ")})`,
        });
        return;
      }

      const saveRaw = queryParam(req, "save");
      if (saveRaw !== undefined && saveRaw !== "true" && saveRaw !== "false") {
        throw new BadRequest(`save must be "true" or "false"`);
      }
      const wantSave = saveRaw === "true";
      if (wantSave && !options.allowSave) {
        res.status(403).json({ error: "saving reports is disabled on this server" });
        return;
      }

      let findings;
      try {
        findings = ingest(req.body, inputFormat);
      } catch (err) {
        // Validation messages describe the client's own input; safe to return.
        throw new BadRequest((err as Error).message);
      }
      const report = enrichResult(
        triage(findings, {
          ...(options.intel ? { intel: options.intel } : {}),
          ...(epssThreshold !== null ? { epssThreshold } : {}),
        }),
        {
          failOn,
          failOnKev,
          failOnEpss,
          ...(options.intel ? { intel: options.intel.meta } : {}),
        },
      );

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
      if (err instanceof BadRequest) {
        res.status(400).json({ error: err.message });
        return;
      }
      console.error(err);
      res.status(500).json({ error: "internal error" });
    }
  });

  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: "not found" });
  });

  // Final error handler: malformed JSON, oversized bodies, anything unexpected.
  // Always JSON, never Express's default HTML page with a stack trace.
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    if (err.type === "entity.parse.failed") {
      res.status(400).json({ error: "request body is not valid JSON" });
      return;
    }
    if (err.type === "entity.too.large") {
      res.status(413).json({ error: "request body too large" });
      return;
    }
    const status = err.status && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) console.error(err);
    res.status(status).json({ error: status === 500 ? "internal error" : "bad request" });
  });

  return app;
}
