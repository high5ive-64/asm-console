import { describe, expect, it } from "vitest";
import { arcPath, bandRange, needleAngle, polar, ringDashes, sparkPoints } from "../chartGeometry";

describe("ring segments (#179)", () => {
  it("splits the circumference in proportion and leaves a gap between neighbours", () => {
    const d = ringDashes([1, 1], 100, 4);
    expect(d[0]).toEqual({ dash: 46, offset: 0 });
    expect(d[1]).toEqual({ dash: 46, offset: 50 });
  });

  it("draws a single value as the whole ring, with no gap", () => {
    expect(ringDashes([5, 0, 0], 100, 4)[0]).toEqual({ dash: 100, offset: 0 });
  });

  it("draws nothing for an all-zero, negative or non-finite ring", () => {
    for (const v of [[0, 0], [-3, 0], [NaN, Infinity]]) expect(ringDashes(v, 100, 4).every((s) => s.dash === 0)).toBe(true);
  });

  it("never gives a segment a negative length when the gap is larger than the segment", () => {
    expect(ringDashes([1, 99], 100, 4)[0].dash).toBe(0);
  });
});

describe("gauge geometry (#179)", () => {
  it("puts 0° at the left end, 90° at the top and 180° at the right end", () => {
    const l = polar(60, 58, 46, 0), t = polar(60, 58, 46, 90), r = polar(60, 58, 46, 180);
    expect(l.x).toBeCloseTo(14);
    expect(l.y).toBeCloseTo(58);
    expect(t.x).toBeCloseTo(60);
    expect(t.y).toBeCloseTo(12);
    expect(r.x).toBeCloseTo(106);
  });

  it("gives each band an equal third of the dial, the needle in its middle", () => {
    expect(bandRange("red")).toEqual([0, 60]);
    expect(bandRange("green")).toEqual([120, 180]);
    expect([needleAngle("red"), needleAngle("amber"), needleAngle("green")]).toEqual([30, 90, 150]);
  });

  it("draws a short arc with the small-arc flag", () => {
    expect(arcPath(60, 58, 46, 2, 58)).toMatch(/^M[\d.]+,[\d.]+ A46,46 0 0 1 /);
  });
});

describe("sparkline points (#179)", () => {
  it("is empty for no data and centred for one value", () => {
    expect(sparkPoints([], 100, 24)).toEqual([]);
    expect(sparkPoints([7], 100, 24)).toEqual([{ x: 50, y: 12 }]);
  });

  it("keeps a flat series at mid-height instead of dividing by zero", () => {
    expect(sparkPoints([4, 4, 4], 100, 24).every((p) => p.y === 12)).toBe(true);
  });

  it("puts the highest value at the top and the lowest at the bottom", () => {
    const p = sparkPoints([1, 9], 100, 24, 3);
    expect(p[0]).toEqual({ x: 0, y: 21 });
    expect(p[1]).toEqual({ x: 100, y: 3 });
  });
});
