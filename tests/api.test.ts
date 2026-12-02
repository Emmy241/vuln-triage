import { describe, it, expect, beforeAll, afterAll } from "vitest";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createApp } from "../src/api.js";

// Generated per run so no credential-shaped literal lives in the repo.
const KEY = randomBytes(24).toString("hex");
const sample = readFileSync("examples/findings.sample.json", "utf8");
let server: Server;
let base: string;

beforeAll(async () => {
  server = createApp({ apiKey: KEY }).listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

function post(path: string, body: string, key: string | null = KEY) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (key) headers.authorization = `Bearer ${key}`;
  return fetch(`${base}${path}`, { method: "POST", headers, body });
}

describe("API", () => {
  it("serves /health without auth", async () => {
    const res = await fetch(`${base}/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get("x-powered-by")).toBeNull();
  });

  it("rejects a missing or wrong key", async () => {
    expect((await post("/triage", sample, null)).status).toBe(401);
    expect((await post("/triage", sample, randomBytes(24).toString("hex"))).status).toBe(401);
  });

  it("triages and applies the gate", async () => {
    const res = await post("/triage?failOn=9", sample);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.meta.gate).toBe("fail");
    expect(body.summary.total).toBe(4);
  });

  it("rejects an invalid failOn instead of reporting a pass", async () => {
    const res = await post("/triage?failOn=abc", sample);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatch(/failOn/);
  });

  it("rejects unknown formats", async () => {
    expect((await post("/triage?inputFormat=trivy", sample)).status).toBe(400);
    expect((await post("/triage?format=html", sample)).status).toBe(400);
  });

  it("returns a JSON 400 for malformed JSON, without a stack trace", async () => {
    const res = await post("/triage", "{bad");
    expect(res.status).toBe(400);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ error: "request body is not valid JSON" });
    expect(text).not.toMatch(/at |node_modules/);
  });

  it("refuses ?save=true unless saving is enabled", async () => {
    expect((await post("/triage?save=true", sample)).status).toBe(403);
  });

  it("returns JSON 404 for unknown routes", async () => {
    const res = await fetch(`${base}/nope`);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not found" });
  });
});

describe("API exploit intel", () => {
  it("returns 503 for an intel gate the server can't evaluate", async () => {
    const res = await post("/triage?failOnKev=true", sample);
    expect(res.status).toBe(503);
    expect((await res.json()).error).toMatch(/KEV/);
  });

  it("validates intel params", async () => {
    expect((await post("/triage?failOnEpss=50", sample)).status).toBe(400);
    expect((await post("/triage?failOnKev=yes", sample)).status).toBe(400);
  });

  it("uses intel loaded at startup", async () => {
    const { loadIntel } = await import("../src/intel.js");
    const intel = await loadIntel({
      kevFile: "examples/intel/kev.sample.json",
      epssFile: "examples/intel/epss.sample.csv",
      cves: [],
    });
    const srv = createApp({ apiKey: KEY, intel }).listen(0);
    await new Promise((r) => srv.once("listening", r));
    const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    try {
      const res = await fetch(`${url}/triage?failOnKev=true`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${KEY}` },
        body: readFileSync("examples/findings.intel.json", "utf8"),
      });
      const body = await res.json();
      expect(body.meta.gate).toBe("fail");
      expect(body.findings[0].priority).toBe("P1");
      expect(body.meta.intel.kev.source).toBe("file");
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });
});
