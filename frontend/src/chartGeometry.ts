// Pure geometry for the gauge, ring and sparkline (#179), kept apart from the SVG so it can be unit-tested.

export interface Seg { key: string; value: number; color: string; label: string; /** shown in place of the value */ note?: string }

/** Where each ring segment starts and how long it is, as stroke-dasharray values on a circle of circumference `c`.
 *  Negative and non-finite values count as 0; an all-zero ring has no segments. `gap` is left between neighbours. */
export function ringDashes(values: number[], c: number, gap = 0): { dash: number; offset: number }[] {
  const v = values.map((x) => (Number.isFinite(x) && x > 0 ? x : 0));
  const total = v.reduce((a, b) => a + b, 0);
  if (total === 0) return v.map(() => ({ dash: 0, offset: 0 }));
  const live = v.filter((x) => x > 0).length;
  const g = live > 1 ? gap : 0;
  let at = 0;
  return v.map((x) => {
    const len = (x / total) * c;
    const seg = { dash: Math.max(0, len - g), offset: at };
    at += len;
    return seg;
  });
}

/** Point on a circle; 0° is the left end of a semicircle gauge and 180° the right end, the arc passing over the top. */
export function polar(cx: number, cy: number, r: number, deg: number): { x: number; y: number } {
  const a = Math.PI - (deg * Math.PI) / 180;
  return { x: cx + r * Math.cos(a), y: cy - r * Math.sin(a) };
}

/** SVG path for an arc of a gauge between two angles (0–180°). */
export function arcPath(cx: number, cy: number, r: number, from: number, to: number): string {
  const s = polar(cx, cy, r, from);
  const e = polar(cx, cy, r, to);
  return `M${s.x.toFixed(2)},${s.y.toFixed(2)} A${r},${r} 0 ${to - from > 180 ? 1 : 0} 1 ${e.x.toFixed(2)},${e.y.toFixed(2)}`;
}

export const BANDS = ["red", "amber", "green"] as const;
export type Band = (typeof BANDS)[number];

/** The gauge has three equal zones; the needle rests in the middle of the scan's band. */
export const bandRange = (b: Band): [number, number] => {
  const i = BANDS.indexOf(b);
  return [i * 60, i * 60 + 60];
};
export const needleAngle = (b: Band): number => bandRange(b)[0] + 30;

/** Sparkline y positions for `values` in a box `w`×`h` with `pad`: a flat series sits mid-height, so it never divides by 0. */
export function sparkPoints(values: number[], w: number, h: number, pad = 3): { x: number; y: number }[] {
  const n = values.length;
  if (n === 0) return [];
  const lo = Math.min(...values);
  const hi = Math.max(...values);
  const span = hi - lo;
  return values.map((v, i) => ({
    x: n === 1 ? w / 2 : (i / (n - 1)) * w,
    y: span === 0 ? h / 2 : h - pad - ((v - lo) / span) * (h - pad * 2),
  }));
}
