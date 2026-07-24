import { describe, it, expect } from "vitest";
import { scoreFromVector, roundup, parseVector } from "../src/cvss.js";

/**
 * These expected values come from the official FIRST CVSS v3.1 calculator, so
 * they double as a conformance check: if the maths drifts, these break.
 */
describe("CVSS v3.1 base score", () => {
  const cases: Array<[string, number]> = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8], // classic critical RCE
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5], // info disclosure
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1], // reflected XSS
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8], // local priv-esc
    ["CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 2.0], // low
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0], // no impact
  ];

  for (const [vector, expected] of cases) {
    it(`scores ${vector} as ${expected}`, () => {
      expect(scoreFromVector(vector)).toBe(expected);
    });
  }

  it("accepts a vector without the CVSS:3.1 prefix", () => {
    expect(scoreFromVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
  });

  it("throws on a vector missing a required metric", () => {
    expect(() => parseVector("CVSS:3.1/AV:N/AC:L")).toThrow(/missing required metric/);
  });
});

describe("roundup", () => {
  it("rounds up to one decimal without float drift", () => {
    expect(roundup(4.02)).toBe(4.1);
    expect(roundup(4.0)).toBe(4.0);
    expect(roundup(6.833)).toBe(6.9);
  });
});
